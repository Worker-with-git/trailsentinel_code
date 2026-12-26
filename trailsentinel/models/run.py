from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import tempfile
from collections import Counter
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Callable

from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from .. import REPO
from ..evaluation import metrics, report
from ..features import encode, slices, vocab
from ..features import weights as group_weights
from . import MODELS_VERSION, base, markov, rules

__all__ = ["FORMAT", "MODELS", "ModelError", "Params", "Loaded", "Built", "load", "build", "write", "default_name",
           "fit_main", "check_main", "main"]

FORMAT = "trailsentinel-model/1"
MODELS = ("rules", "markov", "lstm-ae")
ALL_PARTS = slices.PARTS
SELECTION_PARTS = ("train", "validation")
VOCAB_FILE = "vocab.json"

class ModelError(ValueError):
    pass

@dataclass(frozen=True)
class Params:
    model: str
    variant: str
    state: str | None = None
    k: float | None = None
    weights: bool | None = None
    seed: int = metrics.SEED
    bootstrap: int = metrics.BOOTSTRAP
    selection: bool = False
    exclude_train_denied: bool = False

    def __post_init__(self):
        if self.model not in MODELS:
            raise ModelError(f"неизвестная модель: {self.model}")
        if self.model == "markov" and (self.state not in markov.STATES or self.weights is None):
            raise ModelError("Маркову нужны состояние и признак весов")
        if self.model == "rules" and (self.state, self.k, self.weights) != (None, None, None):
            raise ModelError("у правил нет состояния, k и весов")
        if self.model == "lstm-ae" and (self.state is not None or self.k is not None or self.weights is None):
            raise ModelError("LSTM-AE нужен признак весов, состояние и k применяются к Маркову")
        if self.k is not None and not self.k > 0:
            raise ModelError(f"k должно быть положительным: {self.k}")
        if self.bootstrap < 1:
            raise ModelError("число повторов bootstrap — положительное")
        if self.seed < 0 or (self.model == "lstm-ae" and self.seed >= 2**64):
            raise ModelError("seed должен быть неотрицательным, для LSTM-AE — меньше 2**64")

    def to_json(self) -> dict:
        out = asdict(self)
        return {k: v for k, v in out.items() if k not in ("selection", "exclude_train_denied") or v}

@dataclass
class Loaded:
    slice_name: str
    manifest: dict
    parts: dict[str, list[slices.SliceSession]]
    vocab: vocab.Vocabulary
    seqs: dict[str, list[encode.Encoded]]

@dataclass
class Built:
    content: dict
    files: dict[str, bytes]

    @property
    def sha256(self) -> str:
        return slices.sha256_text(slices.canonical(self.content))

def _ip_ranges(manifest: dict) -> encode.IpRanges:
    want = manifest["content"]["ip_ranges"]["sha256"]
    rel = (manifest.get("info") or {}).get("ip_ranges_path")
    path = REPO / rel if rel else None
    if path is None or not path.exists():
        raise ModelError(f"нет ip-ranges.json среза: {rel}")
    ranges = encode.load_ip_ranges(path)
    if ranges.info["sha256"] != want:
        raise ModelError(f"ip-ranges.json {path} не совпадает со срезом по sha256")
    return ranges

def load(slice_name: str, variant: str, data_dir: Path, *, parts_to_read=ALL_PARTS,
         exclude_train_denied: bool = False) -> Loaded:
    path = Path(data_dir) / "slices" / slice_name
    try:
        manifest, parts = slices.read(path, parts_to_read)
        voc = None if exclude_train_denied else slices.read_vocab(path, manifest, variant)
    except (OSError, KeyError, ValueError, slices.SliceError) as exc:
        raise ModelError(f"срез {slice_name} не читается: {exc}") from exc
    ranges = _ip_ranges(manifest)
    from ..store import db
    engine = db.make_engine()
    try:
        with engine.connect() as conn:
            conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
            seqs = {p: slices.sequences(conn, parts[p], variant, ranges, exclude_denied=exclude_train_denied)
                    for p in parts_to_read}
            conn.rollback()
    except slices.SliceError as exc:
        raise ModelError(str(exc)) from exc
    except OperationalError as exc:
        raise ModelError("локальный PostgreSQL недоступен для чтения среза") from exc
    finally:
        engine.dispose()
    if voc is None:
        voc = vocab.Vocabulary.fit([enc.tokens for enc in seqs["train"]],
                                   min_count=manifest["content"]["vocab_min_count"])
    return Loaded(slice_name, manifest, parts, voc, seqs)

def _load_fit(slice_name: str, params: Params, data_dir: Path) -> Loaded:
    return load(slice_name, params.variant, data_dir,
                parts_to_read=SELECTION_PARTS if params.selection else ALL_PARTS,
                exclude_train_denied=params.exclude_train_denied)

def _days(start: str, end: str) -> float:
    a = datetime.fromisoformat(start.replace("Z", "+00:00"))
    b = datetime.fromisoformat(end.replace("Z", "+00:00"))
    return (b - a).total_seconds() / 86400.0

def _rules_breakdown(loaded: Loaded, rows: list[report.Row], parts: tuple[str, ...]) -> dict:
    voc = loaded.vocab
    train_counts = Counter(t for e in loaded.seqs["train"] for t in e.tokens)
    by_session = {(p, s.session_id): e for p in parts for s, e in zip(loaded.parts[p], loaded.seqs[p])}
    r1: dict = {}
    r3: dict = {}
    for part in parts:
        kinds, unk_tokens, sensitive = Counter(), Counter(), Counter()
        for r in rows:
            if r.part != part:
                continue
            enc = by_session[(part, r.session_id)]
            if r.scored.session["r1"] >= rules.MIN_EVENTS["r1"]:
                unk = sorted({t for t in enc.tokens if t not in voc})
                kinds["new" if any(train_counts[t] == 0 for t in unk) else "rare"] += 1
                unk_tokens.update(unk)
            if r.scored.session["r3"] >= rules.MIN_EVENTS["r3"]:
                flags = rules.event_flags(enc, voc)["r3"]
                sensitive.update({t for t, f in zip(enc.tokens, flags) if f})
        r1[part] = {"sessions": dict(sorted(kinds.items())),
                    "tokens": {t: {"sessions": n, "train_count": train_counts[t]}
                               for t, n in sorted(unk_tokens.items(), key=lambda x: (-x[1], x[0]))}}
        r3[part] = {t: n for t, n in sorted(sensitive.items(), key=lambda x: (-x[1], x[0]))}
    return {"r1": r1, "r3": r3}

def build(loaded: Loaded, params: Params) -> Built:
    voc = loaded.vocab
    sl = loaded.manifest["content"]
    p = sl["params"]
    fit_parts = SELECTION_PARTS if params.selection else ALL_PARTS
    report_parts = fit_parts[1:]
    days = {"validation": _days(p["train_end"], p["val_end"])}
    if not params.selection:
        days["test"] = _days(p["val_end"], p["cut"])
    files: dict[str, bytes] = {}
    experiment = params.selection or params.exclude_train_denied
    if experiment:
        files[VOCAB_FILE] = (voc.canonical() + "\n").encode()
        groups = Counter(s.group for s, enc in zip(loaded.parts["train"], loaded.seqs["train"]) if len(enc))
        if not groups:
            raise ModelError("после фильтрации в train нет событий")
        multipliers = group_weights.group_multipliers(groups)
    else:
        multipliers = {g: d["multiplier"] for g, d in sl["weights"]["groups"].items()} if params.weights else {}
    resolved: dict = {}
    scoring_runtime = nullcontext()
    if params.model == "rules":
        names = rules.SCORES
        model_info = {"format": 1, "min_events": rules.MIN_EVENTS, "sensitive_sha256": rules.sensitive_sha256(),
                      "sensitive": {t: {"category": e.category, "sources": list(e.sources)}
                                    for t, e in rules.SENSITIVE.items()},
                      "sources": {k: {"title": s.title, "url": s.url} for k, s in rules.SOURCES.items()}}
        files["model.json"] = (json.dumps(model_info, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode()
        resolved = {"sensitive_tokens": len(rules.SENSITIVE), "sensitive_sha256": rules.sensitive_sha256()}

        def scorer(enc):
            return rules.score(enc, voc)
    elif params.model == "markov":
        n = markov.n_states(len(voc), params.state)
        train_states = [markov.states(e, voc, params.state) for e in loaded.seqs["train"]]
        val_states = [markov.states(e, voc, params.state) for e in loaded.seqs["validation"]]
        try:
            if params.weights:
                w_train = markov.transition_weights([len(s) for s in train_states],
                                                    [multipliers[s.group] if len(st) or not experiment else 0.0
                                                     for s, st in zip(loaded.parts["train"], train_states)])
                val_mult = group_weights.group_multipliers(Counter(s.group for s in loaded.parts["validation"]))
                w_val = markov.transition_weights([len(s) for s in val_states],
                                                  [val_mult[s.group] for s in loaded.parts["validation"]])
            else:
                w_train, w_val = [1.0] * len(train_states), None
            counts = markov.fit_counts(train_states, w_train, n)
            if params.k is None:
                k, table = markov.select_k(counts, val_states, weights=w_val)
                resolved = {"k": k, "k_selection": {"grid": list(markov.K_GRID), "validation_mean_nll": table}}
            else:
                k = params.k
                resolved = {"k": k}
        except KeyError as exc:
            raise ModelError(f"нет веса группы {exc} в манифесте среза") from exc
        except ValueError as exc:
            raise ModelError(str(exc)) from exc
        model = markov.Markov(params.state, len(voc), k, counts)
        names = markov.SCORES
        files["counts.npy"] = model.counts_bytes()
        files["model.json"] = model.params_json().encode()
        resolved["n_states"] = n
        resolved["train_transitions"] = int(sum(len(s) + 1 for s in train_states if len(s)))
        mass: Counter = Counter()
        for s, st, u in zip(loaded.parts["train"], train_states, w_train):
            mass[s.group] += u * (len(st) + 1) if len(st) else 0.0
        resolved["train_group_share"] = {g: round(m / sum(mass.values()), 6) for g, m in sorted(mass.items())}

        def scorer(enc):
            return model.score(enc, voc)
    else:
        from . import lstm_ae

        train = [lstm_ae.session_windows(e, voc) for e in loaded.seqs["train"]]
        validation = [lstm_ae.session_windows(e, voc) for e in loaded.seqs["validation"]]
        try:
            train_weights = [multipliers[s.group] if params.weights and (len(seq) or not experiment) else 1.0
                             for s, seq in zip(loaded.parts["train"], train)]
            model, resolved = lstm_ae.fit(train, validation, train_weights, len(voc), params.seed)
        except KeyError as exc:
            raise ModelError(f"нет веса группы {exc} в манифесте среза") from exc
        except ValueError as exc:
            raise ModelError(str(exc)) from exc
        names = lstm_ae.SCORES
        files[lstm_ae.WEIGHTS_FILE] = model.weights_bytes()
        files["model.json"] = (json.dumps(model.metadata(voc), sort_keys=True, indent=1) + "\n").encode()
        scoring_runtime = lstm_ae.cpu_runtime()

        def scorer(enc):
            return model.score(enc, voc)

    rows: list[report.Row] = []
    with scoring_runtime:
        for part in fit_parts:
            for s, enc in zip(loaded.parts[part], loaded.seqs[part]):
                rows.append(report.Row(part, s.session_id, s.group, s.started_at, len(enc), scorer(enc)))
    scored = [r for r in rows if r.part in report_parts]
    if params.model == "rules":
        result = report.fixed(scored, rules.DECISION, days, params.bootstrap, params.seed, parts=report_parts)
        result_extra = {"breakdown": _rules_breakdown(loaded, rows, report_parts)}
    else:
        result = report.calibrated(scored, names, days, metrics.FPR_TARGETS, params.bootstrap, params.seed,
                                   parts=report_parts)
        result_extra = {}
    metrics_doc = report.json_safe({"days": days, "report": result, **result_extra})
    files["metrics.json"] = (json.dumps(metrics_doc, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode()
    lines = [slices.canonical(report.json_safe({"part": r.part, "session_id": r.session_id, "group": r.group,
                                                "started_at": r.started_at, "events": r.events,
                                                **r.scored.to_json()}))
             for r in rows]
    files["scores.jsonl"] = "".join(line + "\n" for line in lines).encode()

    content = {
        "format": FORMAT,
        "models_version": MODELS_VERSION,
        "features_version": sl["features_version"],
        "labels_version": sl["labels_version"],
        "sessions_algorithm_version": sl["sessions_algorithm_version"],
        "slice": {"name": loaded.slice_name, "sha256": loaded.manifest["slice_sha256"], "params": p},
        "vocab": {"variant": params.variant, "sha256": voc.sha256(), "size": len(voc)},
        "params": params.to_json(),
        "resolved": report.json_safe(resolved),
        "parts": {part: {"sessions": sum(1 for r in rows if r.part == part),
                         "empty": sum(1 for r in rows if r.part == part and r.events == 0),
                         "events": sum(r.events for r in rows if r.part == part),
                         "windows": sum(len(r.scored.starts) for r in rows if r.part == part)}
                  for part in fit_parts},
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())},
        "summary": report.json_safe(report.summary(result, report_parts)),
    }
    if experiment:
        content["train_groups"] = {g: {"sessions": n, "multiplier": multipliers[g]} for g, n in sorted(groups.items())}
    return Built(content, files)

def read_manifest(path: Path) -> dict:
    stored = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    content = stored["content"]
    if content.get("format") != FORMAT:
        raise ModelError(f"формат модели {content.get('format')}, ожидается {FORMAT}")
    if slices.sha256_text(slices.canonical(content)) != stored["content_sha256"]:
        raise ModelError("манифест модели не совпадает со своим sha256")
    return stored

def _verified_file(path: Path, content: dict, name: str) -> bytes:
    data = (path / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != content["files"].get(name):
        raise ModelError(f"файл модели {path.name} изменён: {name}")
    return data

@dataclass(frozen=True)
class SavedModel:
    vocab: vocab.Vocabulary
    score: Callable[[encode.Encoded], base.Scored]
    validation: dict

def load_saved(path: Path, manifest: dict, slice_sha: str, slice_vocab: vocab.Vocabulary | None = None) -> SavedModel:
    content = manifest["content"]
    if content["slice"]["sha256"] != slice_sha:
        raise ModelError(f"модель {path.name} построена на другом срезе")
    voc = slice_vocab
    if VOCAB_FILE in content["files"]:
        voc = vocab.Vocabulary.from_dict(json.loads(_verified_file(path, content, VOCAB_FILE)))
    if voc is None or voc.sha256() != content["vocab"]["sha256"]:
        raise ModelError(f"словарь модели {path.name} не совпадает с манифестом")
    document = json.loads(_verified_file(path, content, "metrics.json"))["report"]
    for levels in document.values():
        for entries in levels.values():
            for entry in ((entries,) if "decision" in entries else entries.values()):
                entry.pop("test", None)
                entry.pop("by_group", None)
    kind = content["params"]["model"]
    model_doc = json.loads(_verified_file(path, content, "model.json"))
    if kind == "rules":
        if model_doc["sensitive_sha256"] != rules.sensitive_sha256() or model_doc["min_events"] != rules.MIN_EVENTS:
            raise ModelError(f"правила модели {path.name} отличаются от текущих правил")
        return SavedModel(voc, lambda enc: rules.score(enc, voc), document)
    if kind == "markov":
        model = markov.Markov.load(model_doc, _verified_file(path, content, "counts.npy"))
    elif kind == "lstm-ae":
        from . import lstm_ae

        model = lstm_ae.LstmAE.load(model_doc, _verified_file(path, content, lstm_ae.WEIGHTS_FILE), voc)
    else:
        raise ModelError(f"неизвестный тип модели {path.name}: {kind}")
    return SavedModel(voc, lambda enc: model.score(enc, voc), document)

def _versions() -> dict:
    out = {"python": platform.python_version()}
    for pkg in ("numpy", "scikit-learn", "torch"):
        try:
            out[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            out[pkg] = None
    return out

def write(built: Built, out: Path, name: str, overwrite: bool = False) -> dict:
    if out.exists() and not overwrite:
        raise ModelError(f"модель уже есть: {out} (повтор — model check, замена — --overwrite)")
    manifest = {"content_sha256": built.sha256, "content": built.content,
                "info": {"name": name, "created_at": slices.iso(datetime.now(timezone.utc)), **slices.git_state(),
                         **_versions()}}
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-", dir=out.parent))
    try:
        for fname, data in built.files.items():
            (tmp / fname).write_bytes(data)
        (tmp / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                                           encoding="utf-8")
        if out.exists():
            shutil.rmtree(out)
        tmp.rename(out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return manifest

def default_name(params: Params) -> str:
    suffix = ("-no-denied" if params.exclude_train_denied else "") + ("-dev" if params.selection else "")
    if params.model == "rules":
        return f"rules-{params.variant}{suffix}"
    if params.model == "lstm-ae":
        return f"lstm-ae-{params.variant}-seed{params.seed}" + ("" if params.weights else "-nw") + suffix
    name = f"markov-{params.state}-{params.variant}"
    if not params.weights:
        name += "-nw"
    if params.k is not None:
        name += f"-k{params.k:g}"
    return name + suffix

def _model_dir(data_dir: Path, slice_name: str, name: str) -> Path:
    return Path(data_dir) / "models" / slice_name / name

def _rel(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO))
    except ValueError:
        return str(path)

def _print(obj: dict) -> None:
    print(json.dumps(report.json_safe(obj), ensure_ascii=False, indent=1))

def _params_from_args(args: argparse.Namespace) -> Params:
    experiment = {"selection": args.selection, "exclude_train_denied": args.exclude_train_denied}
    if args.model == "rules":
        return Params("rules", args.variant, seed=args.seed, bootstrap=args.bootstrap, **experiment)
    if args.model == "lstm-ae":
        return Params("lstm-ae", args.variant, weights=not args.no_weights, seed=args.seed, bootstrap=args.bootstrap,
                      **experiment)
    return Params("markov", args.variant, args.state, None if args.k == "auto" else float(args.k),
                  not args.no_weights, args.seed, args.bootstrap, **experiment)

def fit_main(args: argparse.Namespace) -> int:
    try:
        if not slices.NAME.match(args.slice):
            raise ModelError(f"имя среза — как у команды slice: {args.slice}")
        params = _params_from_args(args)
        name = args.name or default_name(params)
        if not slices.NAME.match(name):
            raise ModelError(f"имя модели — строчные латинские буквы, цифры, точка, дефис, подчёркивание: {name}")
        out = _model_dir(args.data_dir, args.slice, name)
        if out.exists() and not args.overwrite:
            raise ModelError(f"модель уже есть: {_rel(out)} (повтор — model check, замена — --overwrite)")
        loaded = _load_fit(args.slice, params, args.data_dir)
        built = build(loaded, params)
        manifest = write(built, out, name, overwrite=args.overwrite)
    except ValueError as exc:
        _print({"status": "error", "error": str(exc)})
        return 1
    _print({"status": "ok", "mode": "fit", "path": _rel(out), "content_sha256": built.sha256,
            "commit": manifest["info"]["commit"], "dirty": manifest["info"]["dirty"],
            "parts": built.content["parts"], "resolved": built.content["resolved"],
            "summary": built.content["summary"]})
    return 0

def check_main(args: argparse.Namespace) -> int:
    out = _model_dir(args.data_dir, args.slice, args.name)
    try:
        stored = read_manifest(out)
        content = stored["content"]
        for fname in content["files"]:
            _verified_file(out, content, fname)
        params = Params(**content["params"])
        loaded = _load_fit(content["slice"]["name"], params, args.data_dir)
        built = build(loaded, params)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        _print({"status": "error", "mode": "check", "path": _rel(out), "error": str(exc)})
        return 1
    same = built.sha256 == stored["content_sha256"]
    diff = sorted(f for f in set(built.content["files"]) | set(content["files"])
                  if built.content["files"].get(f) != content["files"].get(f))
    _print({"status": "ok", "mode": "check", "path": _rel(out), "content_sha256": built.sha256,
            "stored_sha256": stored["content_sha256"], "same": same, "files_differ": diff})
    return 0 if same else 1

def main(args: argparse.Namespace) -> int:
    if args.action == "fit":
        return fit_main(args)
    if args.action == "check":
        return check_main(args)
    return 2
