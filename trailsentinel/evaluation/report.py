from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Mapping, Sequence

import numpy as np

from ..models.base import Scored
from . import metrics

__all__ = ["PARTS", "LEVELS", "Row", "values", "target_key", "calibrated", "fixed", "summary", "json_safe"]

PARTS = ("validation", "test")
LEVELS = ("session", "window")

@dataclass(frozen=True)
class Row:
    part: str
    session_id: str
    group: str
    started_at: str
    events: int
    scored: Scored

def values(rows: Sequence[Row], part: str, name: str, level: str) -> np.ndarray:
    if level == "session":
        return np.array([r.scored.session[name] for r in rows if r.part == part], dtype=np.float64)
    return np.array([x for r in rows if r.part == part for x in r.scored.windows[name]], dtype=np.float64)

def target_key(target: float) -> str:
    return f"fpr_{target:g}"

def _rate(v: np.ndarray, tau: float, days: float | None) -> dict:
    a = int(metrics.alerts(v, tau).sum())
    out = {"n": int(len(v)), "alerts": a, "rate": a / len(v) if len(v) else None}
    if days is not None:
        out["alerts_per_day"] = a / days
    return out

def _by_group(rows: Sequence[Row], part: str, name: str, tau: float) -> dict:
    acc: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        if r.part == part:
            g = acc[r.group]
            g[0] += 1
            g[1] += int(metrics.alerts([r.scored.session[name]], tau)[0])
    return {g: {"sessions": n, "alerts": a, "rate": a / n} for g, (n, a) in sorted(acc.items())}

def _by_day(rows: Sequence[Row], part: str, name: str, tau: float) -> dict:
    acc: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        if r.part == part:
            d = acc[r.started_at[:10]]
            d[0] += 1
            d[1] += int(metrics.alerts([r.scored.session[name]], tau)[0])
    return {day: {"sessions": n, "alerts": a} for day, (n, a) in sorted(acc.items())}

def _session_extras(entry: dict, rows: Sequence[Row], name: str, tau: float, parts: Sequence[str]) -> None:
    entry["by_group"] = {p: _by_group(rows, p, name, tau) for p in parts}
    if "test" in parts:
        entry["test"]["by_day"] = _by_day(rows, "test", name, tau)

def calibrated(rows: Sequence[Row], names: Sequence[str], days: Mapping[str, float],
               targets: Sequence[float] = metrics.FPR_TARGETS, n_boot: int = metrics.BOOTSTRAP,
               seed: int = metrics.SEED, *, parts: Sequence[str] = PARTS) -> dict:
    out: dict = {}
    for name in names:
        out[name] = {}
        for level in LEVELS:
            val = values(rows, "validation", name, level)
            test = values(rows, "test", name, level) if "test" in parts else None
            per_target = {}
            for target in targets:
                tau = metrics.threshold_at_fpr(val, target)
                d = (lambda p: days[p]) if level == "session" else (lambda p: None)
                entry = {"target": target, "threshold": tau, "validation": _rate(val, tau, d("validation"))}
                if test is not None:
                    entry["test"] = {**_rate(test, tau, d("test")),
                                     "rate_ci95": list(metrics.calibrated_rate_ci(val, test, target, n_boot, seed))}
                if level == "session":
                    _session_extras(entry, rows, name, tau, parts)
                per_target[target_key(target)] = entry
            out[name][level] = per_target
    return out

def fixed(rows: Sequence[Row], decisions: Mapping[str, int], days: Mapping[str, float],
          n_boot: int = metrics.BOOTSTRAP, seed: int = metrics.SEED, *, parts: Sequence[str] = PARTS) -> dict:
    out: dict = {}
    for name, minimum in decisions.items():
        tau = minimum - 0.5
        out[name] = {}
        for level in LEVELS:
            entry = {"decision": f">= {minimum}", "threshold": tau}
            for part in parts:
                v = values(rows, part, name, level)
                entry[part] = {**_rate(v, tau, days[part] if level == "session" else None),
                               "rate_ci95": list(metrics.rate_ci(v, tau, n_boot, seed))}
            if level == "session":
                _session_extras(entry, rows, name, tau, parts)
            out[name][level] = entry
    return out

def summary(report: Mapping, parts: Sequence[str] = PARTS) -> dict:
    out = {}
    for name, levels in report.items():
        s = levels["session"]
        entries = {"rule": s} if "decision" in s else s
        out[name] = {key: {"threshold": e["threshold"],
                           **{p: {"alerts": e[p]["alerts"], "n": e[p]["n"], "rate": e[p]["rate"],
                                  "alerts_per_day": e[p]["alerts_per_day"]} for p in parts}}
                     for key, e in entries.items()}
    return out

def json_safe(obj):
    if isinstance(obj, float):
        if math.isnan(obj):
            return None
        if math.isinf(obj):
            return "inf" if obj > 0 else "-inf"
        return obj
    if isinstance(obj, dict):
        return {k: json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [json_safe(v) for v in obj]
    if isinstance(obj, np.generic):
        return json_safe(obj.item())
    return obj
