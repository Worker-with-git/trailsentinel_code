from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

__all__ = ["DECISIONS", "CACHE_FILE", "MAX_COMBOS", "SimResult", "sim_key", "SimCache", "context_entries", "parse",
           "Simulator", "ensure"]

DECISIONS = ("allowed", "implicitDeny", "explicitDeny")
CACHE_FILE = Path("synthetic/iam-cache/simulations.json")
MAX_COMBOS = 1000
RETRY_PAUSES = (2.0, 4.0, 8.0, 16.0)

@dataclass(frozen=True)
class SimResult:
    decision: str
    orgs_allowed: bool | None = None
    boundary_allowed: bool | None = None
    policies: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.decision == "allowed"

def sim_key(principal: str, action: str, resource: str, region: str) -> str:
    return json.dumps([principal, action, resource, region], separators=(",", ":"))

@dataclass
class SimCache:
    path: Path | None
    entries: dict[str, dict] = field(default_factory=dict)
    meta: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "SimCache":
        if not Path(path).exists():
            return cls(Path(path))
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError(f"{path}: неизвестная версия кэша симуляции")
        return cls(Path(path), dict(data.get("entries") or {}), dict(data.get("meta") or {}))

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "meta": self.meta, "entries": self.entries}, ensure_ascii=False,
                                  sort_keys=True, indent=1) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    def get(self, key: str) -> SimResult | None:
        raw = self.entries.get(key)
        if raw is None:
            return None
        return SimResult(raw["decision"], raw.get("orgs_allowed"), raw.get("boundary_allowed"),
                         tuple(raw.get("policies") or ()), tuple(raw.get("missing") or ()))

    def put(self, key: str, result: SimResult) -> None:
        self.entries[key] = {k: (list(v) if isinstance(v, tuple) else v) for k, v in asdict(result).items()}

    def boundary_of(self, principal: str) -> str | None:
        return (self.meta.get("boundaries") or {}).get(principal)

def context_entries(region: str) -> list[dict]:
    return [{"ContextKeyName": "aws:RequestedRegion", "ContextKeyValues": [region], "ContextKeyType": "string"},
            {"ContextKeyName": "aws:SecureTransport", "ContextKeyValues": ["true"], "ContextKeyType": "boolean"}]

def _boundary(detail: dict | None) -> bool | None:
    return (detail or {}).get("AllowedByPermissionsBoundary")

def _policies(statements: Iterable[dict] | None) -> tuple[str, ...]:
    return tuple(sorted({s["SourcePolicyId"] for s in statements or () if s.get("SourcePolicyId")}))

def parse(response: dict, resources: Iterable[str]) -> dict[tuple[str, str], SimResult]:
    wanted = tuple(resources)
    out: dict[tuple[str, str], SimResult] = {}
    for r in response.get("EvaluationResults") or ():
        action = r["EvalActionName"]
        orgs = (r.get("OrganizationsDecisionDetail") or {}).get("AllowedByOrganizations")
        specific = r.get("ResourceSpecificResults") or []
        for s in specific:
            out[(action, s["EvalResourceName"])] = SimResult(
                s["EvalResourceDecision"], orgs,
                _boundary(s.get("PermissionsBoundaryDecisionDetail") or r.get("PermissionsBoundaryDecisionDetail")),
                _policies(s.get("MatchedStatements")), tuple(s.get("MissingContextValues") or ()))
        if not specific or "*" in wanted:
            top = SimResult(r["EvalDecision"], orgs, _boundary(r.get("PermissionsBoundaryDecisionDetail")),
                            _policies(r.get("MatchedStatements")), tuple(r.get("MissingContextValues") or ()))
            for res in wanted:
                if res == "*" or (not specific and len(wanted) == 1):
                    out.setdefault((action, res), top)
    return out

class Simulator:

    def __init__(self, iam, min_interval: float = 1.0, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.iam, self.min_interval, self.sleep, self.clock = iam, min_interval, sleep, clock
        self.requests = 0
        self.throttled = 0
        self._last: float | None = None

    def _pace(self) -> None:
        if self._last is not None:
            wait = self.min_interval - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        self._last = self.clock()

    def _call(self, **kwargs) -> dict:
        for pause in (*RETRY_PAUSES, None):
            self._pace()
            self.requests += 1
            try:
                return self.iam.simulate_principal_policy(**kwargs)
            except Exception as exc:
                code = getattr(exc, "response", {}).get("Error", {}).get("Code")
                if code not in ("Throttling", "ThrottlingException") or pause is None:
                    raise
                self.throttled += 1
                self.sleep(pause)
        raise AssertionError("недостижимо")

    def simulate(self, principal: str, actions: list[str], resources: list[str],
                 region: str) -> dict[tuple[str, str], SimResult]:
        out: dict[tuple[str, str], SimResult] = {}
        marker = None
        while True:
            kwargs = {"PolicySourceArn": principal, "ActionNames": actions, "ResourceArns": resources,
                      "ContextEntries": context_entries(region), "MaxItems": MAX_COMBOS}
            if marker:
                kwargs["Marker"] = marker
            resp = self._call(**kwargs)
            out.update(parse(resp, resources))
            if not resp.get("IsTruncated"):
                return out
            marker = resp["Marker"]

    def boundary(self, role_arn: str) -> str | None:
        self._pace()
        self.requests += 1
        role = self.iam.get_role(RoleName=role_arn.rsplit("/", 1)[-1])["Role"]
        return (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")

def ensure(cache: SimCache, sim: Simulator | None, needs: Iterable[tuple[str, str, str, str]]) -> int:
    missing = sorted({n for n in needs if cache.get(sim_key(*n)) is None})
    principals = sorted({p for p, *_ in needs})
    boundaries = dict(cache.meta.get("boundaries") or {})
    if not missing and all(p in boundaries for p in principals):
        return 0
    if sim is None:
        raise LookupError(f"в кэше симуляции нет {len(missing)} решений (пример: {missing[:1]}); нужен запуск с AWS")
    before = sim.requests
    for p in principals:
        if p not in boundaries:
            boundaries[p] = sim.boundary(p) if ":role/" in p else None
    groups: dict[tuple[str, str, bool], tuple[set, set]] = {}
    for p, action, res, region in missing:
        acts, ress = groups.setdefault((p, region, res == "*"), (set(), set()))
        acts.add(action)
        ress.add(res)
    for (p, region, _star), (acts, ress) in sorted(groups.items()):
        actions, resources = sorted(acts), sorted(ress)
        step = max(1, MAX_COMBOS // len(resources))
        for i in range(0, len(actions), step):
            chunk = actions[i:i + step]
            got = sim.simulate(p, chunk, resources, region)
            for a in chunk:
                for res in resources:
                    if (a, res) not in got:
                        raise LookupError(f"симулятор не вернул решение: {a} на {res} ({p}, {region})")
                    cache.put(sim_key(p, a, res, region), got[(a, res)])
    cache.meta.update({"boundaries": boundaries, "updated_at": datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"), "requests_total": int(cache.meta.get("requests_total", 0)) + sim.requests - before})
    cache.save()
    return sim.requests - before
