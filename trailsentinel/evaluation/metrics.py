from __future__ import annotations

import math
from typing import Sequence

import numpy as np

__all__ = ["FPR_TARGETS", "PREVALENCES", "BOOTSTRAP", "SEED", "CI", "scores_array", "threshold_at_fpr", "alerts",
           "alert_rate", "roc_auc", "prevalence_weights", "pr_auc", "rate_ci", "calibrated_rate_ci"]

FPR_TARGETS = (0.01, 0.005)
PREVALENCES = (0.01, 0.05)
BOOTSTRAP = 1000
SEED = 0
CI = 0.95
_EPS = 1e-9

def scores_array(x: Sequence[float]) -> np.ndarray:
    a = np.asarray(x, dtype=np.float64).reshape(-1)
    return np.where(np.isnan(a), -np.inf, a)

def _allowed(target: float, n: int) -> int:
    if not 0.0 <= target < 1.0:
        raise ValueError(f"доля ложных тревог — от 0 до 1: {target}")
    return int(math.floor(target * n + _EPS))

def threshold_at_fpr(normal: Sequence[float], target: float) -> float:
    s = np.sort(scores_array(normal))
    n = len(s)
    if n == 0:
        raise ValueError("нет нормальных оценок для порога")
    return float(s[n - _allowed(target, n) - 1])

def alerts(scores: Sequence[float], tau: float) -> np.ndarray:
    return scores_array(scores) > tau

def alert_rate(scores: Sequence[float], tau: float) -> float:
    a = alerts(scores, tau)
    return float(a.mean()) if len(a) else math.nan

def _finite(scores: Sequence[float]) -> np.ndarray:
    a = scores_array(scores)
    if np.isneginf(a).any():
        fin = a[np.isfinite(a)]
        a = np.where(np.isneginf(a), (fin.min() if len(fin) else 0.0) - 1.0, a)
    return a

def roc_auc(labels: Sequence[int], scores: Sequence[float]) -> float:
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(np.asarray(labels, dtype=int), _finite(scores)))

def prevalence_weights(labels: Sequence[int], prevalence: float) -> np.ndarray:
    y = np.asarray(labels, dtype=int)
    pos = int(y.sum())
    neg = len(y) - pos
    if pos == 0 or neg == 0:
        raise ValueError("нужны и атаки, и нормальные сессии")
    if not 0.0 < prevalence < 1.0:
        raise ValueError(f"доля атак — строго от 0 до 1: {prevalence}")
    return np.where(y == 1, 1.0, pos * (1.0 - prevalence) / (neg * prevalence))

def pr_auc(labels: Sequence[int], scores: Sequence[float], prevalence: float | None = None) -> float:
    from sklearn.metrics import average_precision_score
    y = np.asarray(labels, dtype=int)
    w = None if prevalence is None else prevalence_weights(y, prevalence)
    return float(average_precision_score(y, _finite(scores), sample_weight=w))

def _percentiles(values: np.ndarray, ci: float = CI) -> tuple[float, float]:
    lo, hi = np.percentile(values, [(1.0 - ci) / 2.0 * 100.0, (1.0 + ci) / 2.0 * 100.0])
    return float(lo), float(hi)

def rate_ci(scores: Sequence[float], tau: float, n_boot: int = BOOTSTRAP, seed: int = SEED) -> tuple[float, float]:
    a = alerts(scores, tau).astype(np.float64)
    if len(a) == 0:
        return math.nan, math.nan
    rng = np.random.default_rng(seed)
    return _percentiles(a[rng.integers(0, len(a), size=(n_boot, len(a)))].mean(axis=1))

def calibrated_rate_ci(normal_val: Sequence[float], scores: Sequence[float], target: float,
                       n_boot: int = BOOTSTRAP, seed: int = SEED) -> tuple[float, float]:
    v, s = scores_array(normal_val), scores_array(scores)
    if len(v) == 0 or len(s) == 0:
        return math.nan, math.nan
    rng = np.random.default_rng(seed)
    vb = np.sort(v[rng.integers(0, len(v), size=(n_boot, len(v)))], axis=1)
    tau = vb[:, len(v) - _allowed(target, len(v)) - 1]
    sb = s[rng.integers(0, len(s), size=(n_boot, len(s)))]
    return _percentiles((sb > tau[:, None]).mean(axis=1))
