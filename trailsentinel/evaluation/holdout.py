from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

import numpy as np

from ..features import encode, vocab, windows
from ..models.base import Scored
from . import metrics, report

INEPT = "inept-user"
ERROR_COLUMN = next(i for i, (name, _) in enumerate(encode.CATEGORICAL) if name == "error")
DENIED_CODE = encode.CATEGORICAL[ERROR_COLUMN][1].index("denied") + 1

@dataclass(frozen=True)
class Sample:
    session_id: str
    started_at: str
    identity: str
    encoded: encode.Encoded
    family: str | None = None
    mode: str | None = None
    marked: frozenset[str] = frozenset()

@dataclass(frozen=True)
class Unit:
    session_id: str
    score: float
    marked: bool
    family: str | None
    mode: str | None
    identity: str
    tokens: str
    day: str
    marked_denials: int

def _unit(sample: Sample, value: float, marked: bool, start: int, end: int, vocabulary: vocab.Vocabulary) -> Unit:
    tokens = sample.encoded.tokens[start:end]
    known = ("known" if all(t in vocabulary for t in tokens) else "unknown") if tokens else "empty"
    event_ids = sample.encoded.event_ids[start:end]
    denials = sample.encoded.cats[start:end, ERROR_COLUMN] == DENIED_CODE
    marked_denials = sum(eid in sample.marked and denied for eid, denied in zip(event_ids, denials))
    return Unit(sample.session_id, value, marked, sample.family, sample.mode, sample.identity, known,
                sample.started_at[:10], int(marked_denials))

def units(rows: list[tuple[Sample, Scored]], name: str, level: str, vocabulary: vocab.Vocabulary) -> list[Unit]:
    out = []
    for sample, scored in rows:
        enc = sample.encoded
        if level == "session":
            out.append(_unit(sample, scored.session[name], bool(sample.marked), 0, len(enc), vocabulary))
        else:
            for start, value in zip(scored.starts, scored.windows[name]):
                end = start + windows.SIZE
                marked = not sample.marked.isdisjoint(enc.event_ids[start:end])
                out.append(_unit(sample, value, marked, start, end, vocabulary))
    return out

def entries(level: dict) -> dict:
    return {"rule": level} if "decision" in level else level

def _rate(numerator: int, denominator: int) -> dict:
    out = {"alerts": int(numerator), "n": int(denominator),
           "rate": float(numerator / denominator) if denominator else None}
    if not denominator:
        out["reason"] = "нет примеров"
    return out

def _alerts(rows: list[Unit], threshold: float) -> dict:
    return _rate(int(metrics.alerts([r.score for r in rows], threshold).sum()), len(rows))

def dev(rows: list[Unit], level: dict, families: tuple[str, ...]) -> dict:
    operating_point = entries(level)
    key = "rule" if "rule" in operating_point else report.target_key(0.01)
    threshold = float(operating_point[key]["threshold"])
    by_family = {f: _alerts([r for r in rows if r.marked and r.family == f], threshold)
                 for f in families if f != INEPT}
    rates = [r["rate"] for r in by_family.values()]
    return {"recall_by_family": by_family, "macro_recall": sum(rates) / len(rates)
            if rates and all(r is not None for r in rates) else None,
            "validation": operating_point[key]["validation"], "threshold": operating_point[key]["threshold"]}

def _ranking(pos: np.ndarray, neg: np.ndarray) -> list[float]:
    p, n = pos.sum(), neg.sum()
    if not p or not n:
        return [float("nan")] * 3
    cp, cn = np.cumsum(pos), np.cumsum(neg)
    auc = (pos * (n - cn + neg / 2)).sum() / (p * n)
    ap = []
    for prevalence in metrics.PREVALENCES:
        scale = p * (1 - prevalence) / (n * prevalence)
        total = cp + scale * cn
        precision = np.divide(cp, total, out=np.zeros_like(total), where=total != 0)
        ap.append(float((pos * precision).sum() / p))
    return [float(auc), *ap]

def _bootstrap(primary: list[Unit], thresholds: dict[str, float], n_boot: int, seed: int) -> dict:
    if not primary:
        return {}
    labels = np.array([r.marked for r in primary], dtype=bool)
    own = np.array([r.family is None for r in primary], dtype=bool)
    scores = metrics.scores_array([r.score for r in primary])
    distinct, ascending = np.unique(scores, return_inverse=True)
    bins = len(distinct) - 1 - ascending
    session_ids = np.unique([r.session_id for r in primary], return_inverse=True)[1]
    positives = np.unique(session_ids[labels])
    negatives = np.setdiff1d(np.unique(session_ids), positives)
    decisions = {key: metrics.alerts(scores, t) for key, t in thresholds.items()}
    rng = np.random.default_rng(seed)
    samples = defaultdict(list)
    for _ in range(n_boot):
        sampled = np.concatenate([rng.choice(g, len(g)) for g in (positives, negatives) if len(g)])
        weight = np.bincount(sampled, minlength=len(positives) + len(negatives))[session_ids]
        pos = np.bincount(bins[labels], weights=weight[labels], minlength=len(distinct))
        neg = np.bincount(bins[~labels], weights=weight[~labels], minlength=len(distinct))
        for name, value in zip(("roc_auc", "pr_auc_0.01", "pr_auc_0.05"), _ranking(pos, neg)):
            samples[name].append(value)
        for key, alarm in decisions.items():
            if (n := weight[labels].sum()):
                samples[f"{key}/recall"].append(weight[labels & alarm].sum() / n)
            if (n := weight[own].sum()):
                samples[f"{key}/fpr"].append(weight[own & alarm].sum() / n)

    alpha = (1 - metrics.CI) / 2
    return {key: np.quantile(valid, (alpha, 1 - alpha)).tolist()
            for key, data in samples.items() if len(valid := np.asarray(data)[np.isfinite(data)])}

def final(rows: list[Unit], level: dict, days: float, n_boot: int, seed: int) -> dict:
    primary = [r for r in rows if r.family != INEPT]
    positive = [r for r in primary if r.marked]
    normal = [r for r in primary if r.family is None]
    inept = [r for r in rows if r.family == INEPT and r.marked]
    denied_series = [r for r in positive if r.marked_denials >= 3]
    inept_denied_series = [r for r in inept if r.marked_denials >= 3]
    y, scores = [r.marked for r in primary], [r.score for r in primary]
    counts = {"positive": len(positive), "negative": len(primary) - len(positive), "normal": len(normal),
              "inept": len(inept)}
    if counts["positive"] and counts["negative"]:
        rank = {"roc_auc": metrics.roc_auc(y, scores),
                **{f"pr_auc_{p:g}": metrics.pr_auc(y, scores, p) for p in metrics.PREVALENCES}}
    else:
        rank = {"roc_auc": None, **{f"pr_auc_{p:g}": None for p in metrics.PREVALENCES},
                "reason": "нет размеченных атак или отрицательных примеров"}

    thresholds = {key: float(entry["threshold"]) for key, entry in entries(level).items()}
    intervals = _bootstrap(primary, thresholds, n_boot, seed)
    groups: dict[str, dict[str, list[Unit]]] = {}
    for attr in ("family", "mode", "identity", "tokens"):
        found: dict[str, list[Unit]] = defaultdict(list)
        for r in primary:
            if (value := getattr(r, attr)) is not None:
                group = found[value]
                if r.marked:
                    group.append(r)
        groups[attr] = dict(sorted(found.items()))
    normal_days = sorted({r.day for r in normal})
    by_threshold = {}
    for key, threshold in thresholds.items():
        recall = _alerts(positive, threshold)
        fpr = _alerts(normal, threshold)
        by_threshold[key] = {
            "threshold": threshold, "recall": {**recall, "ci95": intervals.get(f"{key}/recall")},
            "fpr": {**fpr, "ci95": intervals.get(f"{key}/fpr"),
                    "alerts_per_day": fpr["alerts"] / days if days > 0 else None,
                    "by_day": {d: _alerts([r for r in normal if r.day == d], threshold) for d in normal_days}},
            "inept": _alerts(inept, threshold),
            "recall_denied_series": _alerts(denied_series, threshold),
            "inept_denied_series": _alerts(inept_denied_series, threshold),
            "recall_by": {attr: {label: _alerts(group, threshold) for label, group in labels.items()}
                          for attr, labels in groups.items()},
        }
    return {"counts": counts, "ranking": rank, "ranking_ci95": {k: intervals.get(k) for k in rank if k != "reason"},
            "operating_points": by_threshold}
