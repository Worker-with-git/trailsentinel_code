from __future__ import annotations

import hashlib
import random
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .catalog import CALLS

__all__ = ["TEMPLATES_DIR", "MODES", "CLIENTS", "ADDRESSES", "FOREACH", "REFS", "Step", "Template", "Planned",
           "load_template", "load_templates", "expand"]

TEMPLATES_DIR = Path("synthetic/templates")
MODES = ("standalone", "embedded")
CLIENTS = ("aws-cli", "boto3")
ADDRESSES = ("external", "own")
FOREACH = ("project_roles", "buckets", "sandbox_objects", "prefixes")
REFS = ("sandbox_bucket", "trail_bucket", "ops_bucket", "sandbox_function", "sandbox_log_group", "trail",
        "attacker_user", "attacker_user_id", "attacker_key_id", "attacker_role", "attacker_role_id", "statement_id",
        "code_key", "ami", "key_name", "missing_key", "missing_function", "missing_role", "missing_log_group",
        "missing_trail")
_HEAD = {"family", "title", "references", "identities", "modes", "clients", "addresses", "in_dev", "pace", "steps"}
_STEP = {"call", "args", "foreach", "items", "limit", "regions", "repeat", "p", "dry_run", "pause", "only_allowed",
         "as"}
DEFAULT_REGION = "us-east-2"

@dataclass(frozen=True)
class Step:
    call: str
    args: Mapping[str, Any]
    foreach: str | None = None
    items: tuple[Mapping[str, Any], ...] | None = None
    limit: tuple[int, int] | None = None
    regions: tuple[str, ...] | None = None
    repeat: tuple[int, int] = (1, 1)
    p: float = 1.0
    dry_run: bool = False
    pause: tuple[float, float] | None = None
    only_allowed: bool = False
    as_: str | None = None

@dataclass(frozen=True)
class Template:
    family: str
    title: str
    references: tuple[str, ...]
    identities: tuple[str, ...]
    modes: tuple[str, ...]
    clients: tuple[str, ...]
    addresses: tuple[str, ...]
    in_dev: bool
    pace: tuple[float, float]
    steps: tuple[Step, ...]
    sha256: str

@dataclass(frozen=True)
class Planned:
    step: int
    token: str
    args: Mapping[str, Any]
    client_region: str
    dry_run: bool
    pause: tuple[float, float] | None
    only_allowed: bool
    as_: str | None

def _range(v, name: str, cast=int) -> tuple:
    if not (isinstance(v, list) and len(v) == 2 and cast(v[0]) <= cast(v[1]) and cast(v[0]) >= 0):
        raise ValueError(f"{name}: нужен список [мин, макс], 0 ≤ мин ≤ макс")
    return cast(v[0]), cast(v[1])

def _refs(value: Any) -> list[str]:
    if isinstance(value, str) and value.startswith("@"):
        return [value[1:]]
    if isinstance(value, list):
        return [r for v in value for r in _refs(v)]
    if isinstance(value, dict):
        return [r for v in value.values() for r in _refs(v)]
    return []

def _step(raw: dict, where: str) -> Step:
    extra = set(raw) - _STEP
    if extra:
        raise ValueError(f"{where}: неизвестные ключи {sorted(extra)}")
    token = raw.get("call")
    if token not in CALLS:
        raise ValueError(f"{where}: вызова нет в каталоге: {token}")
    c = CALLS[token]
    if raw.get("foreach") is not None and raw["foreach"] not in FOREACH:
        raise ValueError(f"{where}: неизвестный список foreach: {raw['foreach']}")
    if raw.get("foreach") is not None and raw.get("items") is not None:
        raise ValueError(f"{where}: foreach и items вместе нельзя")
    for ref in _refs(raw.get("args") or {}) + _refs(raw.get("items") or []):
        if ref not in REFS:
            raise ValueError(f"{where}: неизвестная ссылка @{ref}")
    if raw.get("dry_run") and not c.dry_run:
        raise ValueError(f"{where}: {token} не принимает DryRun")
    p = float(raw.get("p", 1.0))
    if not 0.0 < p <= 1.0:
        raise ValueError(f"{where}: p вне (0, 1]")
    if raw.get("as") not in (None, "iam_user"):
        raise ValueError(f"{where}: as может быть только iam_user")
    return Step(token, dict(raw.get("args") or {}), raw.get("foreach"),
                tuple(dict(i) for i in raw["items"]) if raw.get("items") is not None else None,
                _range(raw["limit"], f"{where}.limit") if "limit" in raw else None,
                tuple(raw["regions"]) if raw.get("regions") else None,
                _range(raw.get("repeat", [1, 1]), f"{where}.repeat"), p, bool(raw.get("dry_run", False)),
                _range(raw["pause"], f"{where}.pause", float) if "pause" in raw else None,
                bool(raw.get("only_allowed", False)), raw.get("as"))

def load_template(path: Path) -> Template:
    data = Path(path).read_bytes()
    raw = tomllib.loads(data.decode("utf-8"))
    where = Path(path).name
    extra = set(raw) - _HEAD
    if extra:
        raise ValueError(f"{where}: неизвестные ключи {sorted(extra)}")
    if raw.get("family") != Path(path).stem:
        raise ValueError(f"{where}: family должно совпадать с именем файла")
    for ident in raw["identities"]:
        if ident not in ("persona", "user") and not (ident.startswith("persona:") and len(ident) > 8):
            raise ValueError(f"{where}: неизвестная личность {ident}")
    for key, allowed in (("modes", MODES), ("clients", CLIENTS), ("addresses", ADDRESSES)):
        if not raw[key] or set(raw[key]) - set(allowed):
            raise ValueError(f"{where}: {key} — непустой список из {allowed}")
    steps = tuple(_step(s, f"{where}.steps[{i}]") for i, s in enumerate(raw["steps"]))
    if not steps:
        raise ValueError(f"{where}: нет шагов")
    return Template(raw["family"], raw["title"], tuple(raw.get("references") or ()), tuple(raw["identities"]),
                    tuple(raw["modes"]), tuple(raw["clients"]), tuple(raw["addresses"]), bool(raw["in_dev"]),
                    _range(raw["pace"], f"{where}.pace", float), steps, hashlib.sha256(data).hexdigest())

def load_templates(directory: Path = TEMPLATES_DIR) -> dict[str, Template]:
    out = {}
    for path in sorted(Path(directory).glob("*.toml")):
        t = load_template(path)
        out[t.family] = t
    if not out:
        raise FileNotFoundError(f"нет шаблонов в {directory}")
    return out

def _resolve(value: Any, refs: Mapping[str, Any]) -> Any:
    if isinstance(value, str) and value.startswith("@"):
        return refs[value[1:]]
    if isinstance(value, list):
        return [_resolve(v, refs) for v in value]
    if isinstance(value, dict):
        return {k: _resolve(v, refs) for k, v in value.items()}
    return value

def _pick(seq: list, limit: tuple[int, int] | None, rng: random.Random) -> list:
    if limit is None or len(seq) <= limit[0]:
        return list(seq)
    k = min(len(seq), rng.randint(*limit))
    keep = sorted(rng.sample(range(len(seq)), k))
    return [seq[i] for i in keep]

def expand(t: Template, lists: Mapping[str, list[dict]], refs: Mapping[str, Any],
           rng: random.Random) -> list[Planned]:
    out: list[Planned] = []
    for i, s in enumerate(t.steps):
        if s.p < 1.0 and rng.random() >= s.p:
            continue
        items = [dict(x) for x in lists[s.foreach]] if s.foreach else [dict(x) for x in s.items or ({},)]
        combos = [(item, region) for item in items for region in (s.regions or (DEFAULT_REGION,))]
        for item, region in _pick(combos, s.limit, rng):
            args = {**_resolve(item, refs), **_resolve(dict(s.args), refs)}
            for _ in range(rng.randint(*s.repeat)):
                out.append(Planned(i, s.call, args, region, s.dry_run, s.pause, s.only_allowed, s.as_))
    return out
