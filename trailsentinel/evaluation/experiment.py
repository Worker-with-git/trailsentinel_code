from __future__ import annotations

import json
import os
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from .. import sessions as d1
from ..features import encode, slices
from ..ingest import synthetic
from ..labels.actors import parse_time
from ..models import run
from ..models.base import Scored
from . import holdout, report

DEV_FORMAT = "trailsentinel-model-dev/1"
SELECTION_FORMAT = "trailsentinel-model-selection/1"
TEST_FORMAT = "trailsentinel-model-test/1"

@dataclass(frozen=True)
class BatchSession:
    session: d1.Session
    scenario: dict
    events: list[dict]

def _sha(document: dict) -> str:
    return slices.sha256_text(slices.canonical(document))

def _document(content: dict) -> dict:
    content = report.json_safe(content)
    return {"content_sha256": _sha(content), "content": content}

def _read_document(path: Path, format_: str) -> dict:
    document = json.loads(path.read_bytes())
    content = document["content"]
    if content["format"] != format_ or _sha(content) != document["content_sha256"]:
        raise run.ModelError(f"формат или SHA-256 отчёта неверен: {path}")
    return content

def _write(out: Path | None, content: dict) -> None:
    document = _document(content) | {"info": slices.git_state() | run._versions()}
    if out is None:
        run._print(document)
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=out.parent, prefix=f".{out.name}-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write((json.dumps(document, ensure_ascii=False, indent=1) + "\n").encode())
        os.link(temporary, out)
    finally:
        if temporary is not None:
            temporary.unlink()
    run._print({"status": "ok", "path": str(out), "content_sha256": document["content_sha256"]})

def _bounds(manifest: dict, part: str) -> tuple[str, str]:
    params = manifest["content"]["params"]
    return (params["train_end"], params["val_end"]) if part == "validation" else (params["val_end"], params["cut"])

def _read_batch(data: Path, name: str, sha: str, bounds: tuple[str, str],
                normal: list[slices.SliceSession]) -> tuple[dict, list[BatchSession]]:
    path = data / "synthetic" / name
    manifest = synthetic.load_manifest(path, name)
    if manifest["events_sha256"] != sha:
        raise run.ModelError(f"SHA-256 партии {name} отличается от заданного")
    records = synthetic.read_events(path / synthetic.EVENTS_FILE, manifest)
    config = manifest["config"]
    start, end = map(parse_time, bounds)
    if (parse_time(config["start"]), parse_time(config["end"])) != (start, end):
        raise run.ModelError(f"окно партии {name} не совпадает с выбранной частью среза")
    normal_ids = {s.session_id for s in normal}
    normal_events = {eid for s in normal for eid, _, _ in s.events}
    events = {}
    keys: dict[str, list[d1.Item]] = defaultdict(list)
    for event in records:
        eid, time = event["eventID"], parse_time(event["eventTime"])
        if eid in events or eid in normal_events or not start <= time < end:
            raise run.ModelError(f"повторный, общий со срезом или выходящий за окно eventID в партии {name}")
        events[eid] = event
        keys[d1.key_of_event(event)].append(d1.Item(time, eid))

    owners: dict[str, dict] = {}
    by_owner: dict[str, set[str]] = defaultdict(set)
    scenario_ids: set[str] = set()
    for scenario in manifest["scenarios"]:
        sid, ids, marked = scenario["id"], set(scenario["events"]), set(scenario["malicious"])
        if sid in scenario_ids or len(ids) != len(scenario["events"]) or ids.intersection(owners) or not marked <= ids:
            raise run.ModelError(f"пересекающиеся события или некорректная разметка сценария в партии {name}")
        if scenario["mode"] == "embedded" and scenario["base_session"] not in normal_ids:
            raise run.ModelError(f"исходная сессия встроенного сценария партии {name} вне выбранной части")
        scenario_ids.add(sid)
        owners.update(dict.fromkeys(ids, scenario))
    if owners.keys() != events.keys() or len(events) != manifest["totals"]["records"]:
        raise run.ModelError(f"состав событий партии {name} не совпадает с манифестом")

    sessions = []
    for session in d1.build("synthetic", keys):
        ids = [item.event_id for item in session.items]
        scenario = owners[ids[0]]
        if any(owners[eid] is not scenario for eid in ids):
            raise run.ModelError(f"сессия партии {name} объединяет разные сценарии")
        by_owner[scenario["id"]].add(session.session_id)
        sessions.append(BatchSession(session, scenario, [events[eid] for eid in ids]))
    if len(sessions) != manifest["expected_sessions"]["sessions"] or any(
            by_owner[s["id"]] != set(s["sessions"]) for s in manifest["scenarios"]):
        raise run.ModelError(f"состав сессий партии {name} не совпадает с манифестом")
    coverage = Counter((s["family"], s["mode"]) for s in manifest["scenarios"] if s["malicious"])
    families = sorted(manifest["templates"])
    evidence = {"name": name, "events_sha256": sha, "manifest_sha256": _sha(manifest),
                "event_ids": sorted(events), "totals": manifest["totals"], "sessions": len(sessions),
                "marked_scenarios": {f: {m: coverage[f, m] for m in ("embedded", "standalone")} for f in families},
                "skipped": manifest["skipped"], "window": list(bounds), "seed": config["seed"]}
    return evidence, sessions

def _model_ref(name: str, manifest: dict, saved: run.SavedModel) -> dict:
    content = manifest["content"]
    thresholds = {score: {level: {point: entry["threshold"] for point, entry in holdout.entries(data).items()}
                          for level, data in levels.items()} for score, levels in saved.validation.items()}
    return {"name": name, "sha256": manifest["content_sha256"], "params": content["params"],
            "resolved": content["resolved"], "thresholds": thresholds}

def _samples(loaded: run.Loaded, part: str, sessions: list[BatchSession], variant: str) -> list[holdout.Sample]:
    ranges = run._ip_ranges(loaded.manifest)
    out = [holdout.Sample(s.session_id, s.started_at, s.group, enc)
           for s, enc in zip(loaded.parts[part], loaded.seqs[part])]
    for c in sessions:
        scenario = c.scenario
        marked = frozenset(scenario["malicious"]).intersection(i.event_id for i in c.session.items)
        enc = encode.session_features(c.events, ranges, variant)
        out.append(holdout.Sample(c.session.session_id, slices.iso(c.session.started_at),
                                  scenario["identity"]["name"], enc, scenario["family"], scenario["mode"], marked))
    return out

def _score_rows(rows: list[tuple[holdout.Sample, Scored]]) -> list[dict]:
    return [{"session_id": s.session_id, "started_at": s.started_at, "identity": s.identity, "family": s.family,
             "mode": s.mode, "event_ids": s.encoded.event_ids, "marked": sorted(s.marked), "starts": scores.starts,
             "denied": [eid for eid, code in zip(s.encoded.event_ids, s.encoded.cats[:, holdout.ERROR_COLUMN])
                        if code == holdout.DENIED_CODE],
             "scores": scores.session, "windows": scores.windows} for s, scores in rows]

def _open_candidate(data: Path, slice_name: str, name: str) -> tuple[Path, dict]:
    if not slices.NAME.fullmatch(name):
        raise run.ModelError(f"недопустимое имя модели: {name}")
    directory = run._model_dir(data, slice_name, name)
    manifest = run.read_manifest(directory)
    content = manifest["content"]
    if content["slice"]["name"] != slice_name or not content["params"].get("selection"):
        raise run.ModelError(f"для оценки нужна модель этого среза из model fit --selection: {name}")
    if set(content["parts"]) != set(run.SELECTION_PARTS) or run.VOCAB_FILE not in content["files"]:
        raise run.ModelError(f"модель {name} должна содержать только train и validation и собственный словарь")
    return directory, manifest

def evaluate(args) -> dict:
    if not slices.NAME.fullmatch(args.slice) or not slices.NAME.fullmatch(args.batch):
        raise run.ModelError("недопустимое имя среза или партии")
    is_test = args.part == "test"
    if is_test and (args.selection is None or args.name is not None):
        raise run.ModelError("для test нужен --selection с зафиксированным выбором")
    if not is_test and (args.name is None or args.selection is not None):
        raise run.ModelError("для validation нужна одна модель через --name")
    if args.bootstrap < 1:
        raise run.ModelError("число повторов bootstrap должно быть положительным")

    frozen = _read_document(args.selection, SELECTION_FORMAT) if is_test else None
    frozen_models = frozen["models"] if frozen else []
    names = [m["name"] for m in frozen_models] if frozen else [args.name]
    candidates = [_open_candidate(args.data_dir, args.slice, name) for name in names]
    if not candidates:
        raise run.ModelError("в зафиксированном списке нет моделей")
    slice_dir = args.data_dir / "slices" / args.slice
    manifest, parts = slices.read(slice_dir, () if frozen else ("validation",))
    slice_ref = {"name": args.slice, "sha256": manifest["slice_sha256"]}
    if frozen and frozen["slice"] != slice_ref:
        raise run.ModelError("выбор зафиксирован для другого среза")

    models = []
    for name, (directory, artifact) in zip(names, candidates):
        saved = run.load_saved(directory, artifact, slice_ref["sha256"])
        ref = _model_ref(name, artifact, saved)
        models.append((ref, saved))
    if frozen and [ref for ref, _ in models] != frozen_models:
        raise run.ModelError("артефакт, параметры или пороги модели изменились после фиксации выбора")

    if frozen:
        if args.batch == frozen["dev"]["name"] or args.batch_sha256 == frozen["dev"]["events_sha256"]:
            raise run.ModelError("для test нужна партия, отличная от dev")
        full_manifest, parts = slices.read(slice_dir)
        if full_manifest["slice_sha256"] != slice_ref["sha256"]:
            raise run.ModelError("срез изменился во время расчёта")
    bounds = _bounds(manifest, args.part)
    batch, batch_sessions = _read_batch(args.data_dir, args.batch, args.batch_sha256, bounds, parts[args.part])
    if frozen:
        dev_ids, test_ids = set(frozen["dev"]["event_ids"]), set(batch["event_ids"])
        normal_ids = {eid for part in parts.values() for session in part for eid, _, _ in session.events}
        if not dev_ids.isdisjoint(test_ids) or not normal_ids.isdisjoint(dev_ids | test_ids):
            raise run.ModelError("есть общие eventID между срезом или размеченными партиями")
        if frozen["dev"]["seed"] == batch["seed"]:
            raise run.ModelError("для dev и test нужны разные seed партии")

    encoded = {}
    results = []
    for ref, saved in models:
        variant = ref["params"]["variant"]
        if variant not in encoded:
            loaded = run.load(args.slice, variant, args.data_dir, parts_to_read=(args.part,))
            if loaded.manifest["slice_sha256"] != slice_ref["sha256"]:
                raise run.ModelError("срез изменился во время расчёта")
            encoded[variant] = _samples(loaded, args.part, batch_sessions, variant)
        rows = [(sample, saved.score(sample.encoded)) for sample in encoded[variant]]
        if not frozen:
            dev = {score: holdout.dev(holdout.units(rows, score, "session", saved.vocab), levels["session"],
                                      tuple(batch["marked_scenarios"]))
                   for score, levels in saved.validation.items()}
            return {"format": DEV_FORMAT, "slice": slice_ref, "batch": batch, "model": ref, "table": dev}
        table = {score: {level: holdout.final(holdout.units(rows, score, level, saved.vocab), entry,
                                              run._days(*bounds), args.bootstrap, 0)
                         for level, entry in levels.items()} for score, levels in saved.validation.items()}
        results.append({"model": ref, "table": table, "scores": _score_rows(rows)})
    new_families = sorted(set(batch["marked_scenarios"]) - set(frozen["dev"]["marked_scenarios"]) - {holdout.INEPT})
    return {"format": TEST_FORMAT, "slice": slice_ref, "batch": batch, "selection_sha256": _sha(frozen),
            "new_test_families": new_families,
            "bootstrap": {"seed": 0, "n": args.bootstrap}, "winner": frozen["winner"],
            "models": results, "lstm_seed_spread": _seed_spread(results)}

def _comparison_key(ref: dict) -> str:
    return slices.canonical({k: v for k, v in ref["params"].items() if k != "seed"})

def _seed_spread(results: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for item in results:
        if item["model"]["params"]["model"] == "lstm-ae":
            grouped[_comparison_key(item["model"])].append(item)
    spread = []
    for key, items in sorted(grouped.items()):
        for score in sorted(items[0]["table"]):
            for level, stats in items[0]["table"][score].items():
                points = {}
                for point in stats["operating_points"]:
                    values = {str(item["model"]["params"]["seed"]):
                              item["table"][score][level]["operating_points"][point]["recall"]["rate"] for item in items}
                    defined = [value for value in values.values() if value is not None]
                    points[point] = {"recall_by_seed": values,
                                     "range": [min(defined), max(defined)] if defined else None}
                spread.append({"params": json.loads(key), "score": score, "level": level, "points": points})
    return spread

def select(paths: list[Path]) -> dict:
    dev = [_read_document(path, DEV_FORMAT) for path in paths]
    first = dev[0]
    if any(x["slice"] != first["slice"] or x["batch"] != first["batch"] for x in dev):
        raise run.ModelError("для сравнения нужны один и тот же срез и одна партия dev")
    models = sorted((x["model"] for x in dev), key=lambda m: m["name"])
    if len({m["name"] for m in models}) != len(models):
        raise run.ModelError("модель указана дважды")
    grouped = defaultdict(list)
    for item in dev:
        params = item["model"]["params"]
        if params["model"] != "rules":
            grouped[_comparison_key(item["model"])].append(item)
    choices = []
    for key, items in sorted(grouped.items()):
        params = json.loads(key)
        kind = params["model"]
        items.sort(key=lambda x: x["model"]["params"]["seed"])
        seeds = [x["model"]["params"]["seed"] for x in items]
        if (kind == "lstm-ae" and seeds != [0, 1, 2]) or (kind == "markov" and len(items) != 1):
            raise run.ModelError("для одного сочетания нужен один Марков или LSTM-AE с seed 0, 1 и 2")
        complexity = 2 if kind == "lstm-ae" else int(params["state"] == "token-error")
        for score in sorted(items[0]["table"]):
            points = [x["table"][score] for x in items]
            recalls = [p["macro_recall"] for p in points]
            fprs = [p["validation"]["rate"] for p in points]
            if any(x is None for x in recalls + fprs):
                continue
            choices.append({"params": params, "score": score, "models": sorted(x["model"]["name"] for x in items),
                            "macro_recall": sum(recalls) / len(recalls), "validation_fpr": sum(fprs) / len(fprs),
                            "complexity": complexity})
    if not choices:
        raise run.ModelError("нет сравнимых обучаемых моделей с определённой полнотой на dev")
    choices.sort(key=lambda c: (-c["macro_recall"], c["validation_fpr"], c["complexity"], c["models"], c["score"]))
    return {"format": SELECTION_FORMAT, "slice": first["slice"], "dev": first["batch"], "models": models,
            "winner": choices[0], "comparisons": choices}

def main(args) -> int:
    try:
        if args.out is not None and args.out.exists():
            raise run.ModelError(f"файл уже существует: {args.out}")
        content = select(args.reports) if args.action == "select" else evaluate(args)
        _write(args.out, content)
    except (OSError, KeyError, TypeError, ValueError, slices.SliceError) as exc:
        run._print({"status": "error", "error": str(exc)})
        return 1
    return 0
