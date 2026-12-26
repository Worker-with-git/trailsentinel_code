from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .. import DATA_DIR, REPO
from ..features import FEATURES_VERSION, encode, slices, vocab
from ..labels import RULES_VERSION as LABELS_VERSION
from ..models import MODELS_VERSION, rules
from ..models import run as model_run
from ..sessions import ALGORITHM_VERSION as SESSIONS_ALGORITHM_VERSION

__all__ = [
    "BundleError",
    "ModelSpec",
    "BundleSpec",
    "DEFAULT_BUNDLE_SPEC",
    "LoadedBundle",
    "load_bundle",
]

class BundleError(ValueError):
    pass

@dataclass(frozen=True)
class ModelSpec:
    kind: str
    name: str
    content_sha256: str | None = None

@dataclass(frozen=True)
class BundleSpec:
    slice_name: str
    variant: str
    lstm: ModelSpec
    markov: ModelSpec
    rules: ModelSpec
    slice_sha256: str | None = None
    ip_ranges_sha256: str | None = None
    vocab_sha256: str | None = None
    vocab_size: int | None = None
    ip_ranges_path: Path | None = None

DEFAULT_BUNDLE_SPEC = BundleSpec(
    slice_name="s04-20261207",
    variant="direct",
    slice_sha256="570415cd48e4bc310c8e6fc2aa8e2c07665d41f2f30d002f5ca6ec59e988e1c4",
    ip_ranges_sha256="0b5bfcda2dd1f8077c53b15f2684fe3809c5360a281078881ec2e0b9671a9153",
    vocab_sha256="b18717e02bfcab97dd825880ae7695c193dee791cffb31508bbeb4032934eb79",
    vocab_size=106,
    lstm=ModelSpec(
        kind="lstm-ae",
        name="lstm-ae-direct-seed0-dev",
        content_sha256="a6eb594968f80ef91adcef124dfb5ff084f2c1ec2b87d6389419e843da040a81",
    ),
    markov=ModelSpec(
        kind="markov",
        name="markov-token-direct-dev",
        content_sha256="318d3aa938544e8440511c7a420e875906c88339b834d21b419aae3cab5612d5",
    ),
    rules=ModelSpec(
        kind="rules",
        name="rules-direct-dev",
        content_sha256="873ef1e56333693b089bb4143cfe64bfe9319e9d0211a37ebf6bb6d9593e11cc",
    ),
)

@dataclass(frozen=True)
class LoadedBundle:
    bundle_sha256: str
    slice_name: str
    slice_sha256: str
    slice_cut: str
    variant: str
    ip_ranges_sha256: str
    ip_ranges: encode.IpRanges
    vocab: vocab.Vocabulary
    lstm: model_run.SavedModel
    markov: model_run.SavedModel
    rules: model_run.SavedModel
    lstm_thr_01: float
    lstm_thr_005: float
    markov_thr_01: float
    markov_thr_005: float
    models_json: dict[str, Any]

def _check_versions(container: Mapping[str, Any], label: str, *, require_models_version: bool) -> None:
    expected: dict[str, int] = {
        "features_version": FEATURES_VERSION,
        "labels_version": LABELS_VERSION,
        "sessions_algorithm_version": SESSIONS_ALGORITHM_VERSION,
    }
    if require_models_version:
        expected["models_version"] = MODELS_VERSION
    for key, want in expected.items():
        got = container.get(key)
        if got != want:
            raise BundleError(f"{label}: несовместимая версия {key}={got!r}, ожидается {want!r}")

def _check_db_meta(db_meta: Mapping[str, Any]) -> None:
    checks = (
        ("labels_version", LABELS_VERSION),
        ("sessions_algorithm_version", SESSIONS_ALGORITHM_VERSION),
    )
    for key, want in checks:
        if key in db_meta and db_meta[key] != want:
            raise BundleError(
                f"таблица meta в БД: несовместимая версия {key}={db_meta[key]!r}, ожидается {want!r}"
            )

def _resolve_ip_ranges(
    slice_manifest: Mapping[str, Any],
    spec: BundleSpec,
    data_dir: Path,
    repo_dir: Path,
) -> encode.IpRanges:
    want_slice = (slice_manifest.get("content") or {}).get("ip_ranges", {}).get("sha256")
    if not want_slice:
        raise BundleError("в манифесте среза отсутствует sha256 снимка ip-ranges.json")
    if spec.ip_ranges_sha256 and want_slice != spec.ip_ranges_sha256:
        raise BundleError(
            f"sha256 ip-ranges.json в срезе ({want_slice}) не совпадает с ожидаемым ({spec.ip_ranges_sha256})"
        )

    candidates: list[Path] = []
    if spec.ip_ranges_path is not None:
        candidates.append(Path(spec.ip_ranges_path))
    else:
        rel = (slice_manifest.get("info") or {}).get("ip_ranges_path")
        if rel:
            p = Path(rel)
            if p.is_absolute():
                candidates.append(p)
            else:
                if p.parts and p.parts[0] == "data":
                    candidates.append(Path(data_dir) / Path(*p.parts[1:]))
                candidates.append(Path(repo_dir) / p)

    chosen = next((c for c in candidates if c.is_file()), None)
    if chosen is None:
        rel = (slice_manifest.get("info") or {}).get("ip_ranges_path")
        raise BundleError(f"не найден снимок ip-ranges.json среза: {spec.ip_ranges_path or rel}")

    try:
        ranges = encode.load_ip_ranges(chosen)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise BundleError(f"не удалось прочитать ip-ranges.json ({chosen}): {exc}") from exc

    got_sha = ranges.info.get("sha256")
    if got_sha != want_slice:
        raise BundleError(
            f"повреждён или подменён ip-ranges.json ({chosen}): sha256={got_sha}, ожидается {want_slice}"
        )
    if spec.ip_ranges_sha256 and got_sha != spec.ip_ranges_sha256:
        raise BundleError(
            f"ip-ranges.json ({chosen}): sha256={got_sha}, ожидается {spec.ip_ranges_sha256}"
        )
    return ranges

def _verify_all_model_files(model_dir: Path, content: Mapping[str, Any]) -> dict[str, str]:
    files = content.get("files")
    if not isinstance(files, Mapping) or not files:
        raise BundleError(f"манифест модели {model_dir.name} не содержит списка файлов")
    verified: dict[str, str] = {}
    for fname, expected_sha in sorted(files.items()):
        fpath = model_dir / fname
        if not fpath.is_file():
            raise BundleError(f"отсутствует файл модели {model_dir.name}: {fname}")
        try:
            actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
        except OSError as exc:
            raise BundleError(f"не читается файл модели {model_dir.name}/{fname}: {exc}") from exc
        if actual_sha != expected_sha:
            raise BundleError(
                f"файл модели {model_dir.name}/{fname} изменён: sha256={actual_sha}, ожидается {expected_sha}"
            )
        verified[fname] = actual_sha
    return verified

def _extract_thresholds(saved: model_run.SavedModel, metric_name: str, model_name: str) -> tuple[float, float]:
    try:
        session_levels = saved.validation[metric_name]["session"]
        thr_01 = float(session_levels["fpr_0.01"]["threshold"])
        thr_005 = float(session_levels["fpr_0.005"]["threshold"])
    except (KeyError, TypeError, ValueError) as exc:
        raise BundleError(
            f"модель {model_name}: отсутствуют пороги {metric_name} (fpr_0.01 / fpr_0.005) в metrics.json"
        ) from exc
    if not (math.isfinite(thr_01) and math.isfinite(thr_005)):
        raise BundleError(f"модель {model_name}: неконечные пороги ({thr_01}, {thr_005})")
    if thr_005 < thr_01:
        raise BundleError(
            f"модель {model_name}: порог 0,5 % ({thr_005}) меньше порога 1 % ({thr_01})"
        )
    return thr_01, thr_005

def _load_one_model(
    models_root: Path,
    model_spec: ModelSpec,
    spec: BundleSpec,
    slice_sha256: str,
    slice_vocab: vocab.Vocabulary,
) -> tuple[model_run.SavedModel, dict[str, Any], dict[str, str]]:
    model_dir = models_root / model_spec.name
    if not model_dir.is_dir():
        raise BundleError(f"не найден каталог модели: {model_dir}")
    try:
        manifest = model_run.read_manifest(model_dir)
    except (OSError, KeyError, ValueError, json.JSONDecodeError, model_run.ModelError) as exc:
        raise BundleError(f"манифест модели {model_spec.name} не прошёл проверку: {exc}") from exc

    content_sha = manifest["content_sha256"]
    if model_spec.content_sha256 and content_sha != model_spec.content_sha256:
        raise BundleError(
            f"модель {model_spec.name}: content_sha256={content_sha}, ожидается {model_spec.content_sha256}"
        )

    content = manifest["content"]
    _check_versions(content, f"модель {model_spec.name}", require_models_version=True)

    params = content.get("params") or {}
    if params.get("model") != model_spec.kind:
        raise BundleError(
            f"модель {model_spec.name}: тип {params.get('model')!r}, ожидается {model_spec.kind!r}"
        )
    if params.get("variant") != spec.variant:
        raise BundleError(
            f"модель {model_spec.name}: вариант {params.get('variant')!r}, ожидается {spec.variant!r}"
        )
    if (content.get("slice") or {}).get("name") != spec.slice_name:
        raise BundleError(
            f"модель {model_spec.name}: срез {(content.get('slice') or {}).get('name')!r}, "
            f"ожидается {spec.slice_name!r}"
        )
    if (content.get("slice") or {}).get("sha256") != slice_sha256:
        raise BundleError(f"модель {model_spec.name}: slice_sha256 не совпадает со срезом {spec.slice_name}")

    vocab_meta = content.get("vocab") or {}
    if vocab_meta.get("sha256") != slice_vocab.sha256():
        raise BundleError(f"модель {model_spec.name}: словарь не совпадает со словарём среза")
    if spec.vocab_size is not None and vocab_meta.get("size") != spec.vocab_size:
        raise BundleError(
            f"модель {model_spec.name}: размер словаря {vocab_meta.get('size')}, ожидается {spec.vocab_size}"
        )

    verified_files = _verify_all_model_files(model_dir, content)

    try:
        saved = model_run.load_saved(model_dir, manifest, slice_sha256, slice_vocab)
    except (OSError, KeyError, ValueError, json.JSONDecodeError, model_run.ModelError) as exc:
        raise BundleError(f"ошибка загрузки модели {model_spec.name}: {exc}") from exc

    if saved.vocab.sha256() != slice_vocab.sha256():
        raise BundleError(f"загруженный словарь модели {model_spec.name} отличается от словаря среза")

    return saved, manifest, verified_files

def load_bundle(
    data_dir: Path = DATA_DIR,
    spec: BundleSpec = DEFAULT_BUNDLE_SPEC,
    *,
    repo_dir: Path = REPO,
    expected_db_meta: Mapping[str, Any] | None = None,
) -> LoadedBundle:
    data_dir = Path(data_dir)
    if expected_db_meta is not None:
        _check_db_meta(expected_db_meta)

    slice_dir = data_dir / "slices" / spec.slice_name
    if not slice_dir.is_dir():
        raise BundleError(f"не найден каталог среза: {slice_dir}")
    try:
        slice_manifest, _ = slices.read(slice_dir, parts_to_read=())
    except (OSError, KeyError, ValueError, json.JSONDecodeError, slices.SliceError) as exc:
        raise BundleError(f"манифест среза {spec.slice_name} не прошёл проверку: {exc}") from exc

    slice_sha256 = slice_manifest["slice_sha256"]
    if spec.slice_sha256 and slice_sha256 != spec.slice_sha256:
        raise BundleError(
            f"срез {spec.slice_name}: slice_sha256={slice_sha256}, ожидается {spec.slice_sha256}"
        )

    slice_content = slice_manifest["content"]
    _check_versions(slice_content, f"срез {spec.slice_name}", require_models_version=False)
    slice_cut = (slice_content.get("params") or {}).get("cut")
    if not isinstance(slice_cut, str) or not slice_cut:
        raise BundleError(f"в манифесте среза {spec.slice_name} отсутствует дата cut")

    ranges = _resolve_ip_ranges(slice_manifest, spec, data_dir, repo_dir)

    try:
        slice_vocab = slices.read_vocab(slice_dir, slice_manifest, spec.variant)
    except (OSError, KeyError, ValueError, json.JSONDecodeError, slices.SliceError) as exc:
        raise BundleError(f"словарь среза {spec.slice_name}/{spec.variant} не прошёл проверку: {exc}") from exc

    vocab_sha = slice_vocab.sha256()
    if spec.vocab_sha256 and vocab_sha != spec.vocab_sha256:
        raise BundleError(
            f"словарь {spec.variant}: sha256={vocab_sha}, ожидается {spec.vocab_sha256}"
        )
    if spec.vocab_size is not None and len(slice_vocab) != spec.vocab_size:
        raise BundleError(
            f"словарь {spec.variant}: размер={len(slice_vocab)}, ожидается {spec.vocab_size}"
        )

    models_root = data_dir / "models" / spec.slice_name
    lstm_saved, lstm_manifest, lstm_files = _load_one_model(
        models_root, spec.lstm, spec, slice_sha256, slice_vocab
    )
    markov_saved, markov_manifest, markov_files = _load_one_model(
        models_root, spec.markov, spec, slice_sha256, slice_vocab
    )
    rules_saved, rules_manifest, rules_files = _load_one_model(
        models_root, spec.rules, spec, slice_sha256, slice_vocab
    )

    lstm_thr_01, lstm_thr_005 = _extract_thresholds(lstm_saved, "mean_reconstruction", spec.lstm.name)
    markov_thr_01, markov_thr_005 = _extract_thresholds(markov_saved, "mean_nll", spec.markov.name)

    identity = {
        "slice_name": spec.slice_name,
        "slice_sha256": slice_sha256,
        "ip_ranges_sha256": ranges.info["sha256"],
        "variant": spec.variant,
        "vocab_sha256": vocab_sha,
        "models": {
            "lstm_ae": {"name": spec.lstm.name, "content_sha256": lstm_manifest["content_sha256"]},
            "markov": {"name": spec.markov.name, "content_sha256": markov_manifest["content_sha256"]},
            "rules": {"name": spec.rules.name, "content_sha256": rules_manifest["content_sha256"]},
        },
    }
    bundle_sha256 = slices.sha256_text(slices.canonical(identity))

    models_json = {
        "variant": spec.variant,
        "slice_cut": slice_cut,
        "vocab_sha256": vocab_sha,
        "vocab_size": len(slice_vocab),
        "versions": {
            "features_version": FEATURES_VERSION,
            "models_version": MODELS_VERSION,
            "labels_version": LABELS_VERSION,
            "sessions_algorithm_version": SESSIONS_ALGORITHM_VERSION,
        },
        "models": {
            "lstm_ae": {
                "name": spec.lstm.name,
                "content_sha256": lstm_manifest["content_sha256"],
                "files": lstm_files,
                "metric": "mean_reconstruction",
                "threshold_01": lstm_thr_01,
                "threshold_005": lstm_thr_005,
            },
            "markov": {
                "name": spec.markov.name,
                "content_sha256": markov_manifest["content_sha256"],
                "files": markov_files,
                "metric": "mean_nll",
                "threshold_01": markov_thr_01,
                "threshold_005": markov_thr_005,
            },
            "rules": {
                "name": spec.rules.name,
                "content_sha256": rules_manifest["content_sha256"],
                "files": rules_files,
                "min_events": dict(rules.MIN_EVENTS),
                "sensitive_sha256": rules.sensitive_sha256(),
            },
        },
    }

    return LoadedBundle(
        bundle_sha256=bundle_sha256,
        slice_name=spec.slice_name,
        slice_sha256=slice_sha256,
        slice_cut=slice_cut,
        variant=spec.variant,
        ip_ranges_sha256=ranges.info["sha256"],
        ip_ranges=ranges,
        vocab=slice_vocab,
        lstm=lstm_saved,
        markov=markov_saved,
        rules=rules_saved,
        lstm_thr_01=lstm_thr_01,
        lstm_thr_005=lstm_thr_005,
        markov_thr_01=markov_thr_01,
        markov_thr_005=markov_thr_005,
        models_json=models_json,
    )
