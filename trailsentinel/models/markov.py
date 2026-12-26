from __future__ import annotations

import hashlib
import io
import json
import math
from dataclasses import dataclass, field
from typing import Sequence

import numpy as np

from ..features import encode, vocab
from .base import Scored, empty, window_bounds

__all__ = ["STATES", "SCORES", "K_GRID", "N_ERRORS", "n_states", "states", "transitions", "transition_weights",
           "fit_counts", "log_probs", "transition_range", "mean_nll", "select_k", "Markov"]

STATES = ("token", "token-error")
SCORES = ("mean_nll", "max_nll")
K_GRID = (0.001, 0.003, 0.01, 0.03, 0.1, 0.3, 1.0)
N_ERRORS = len(encode.ERROR)
_ERR = [name for name, _ in encode.CATEGORICAL].index("error")
FORMAT = 1

def n_states(vocab_size: int, state: str) -> int:
    if state not in STATES:
        raise ValueError(f"неизвестное состояние: {state} (нужно {', '.join(STATES)})")
    base = vocab_size - 1
    return base * N_ERRORS if state == "token-error" else base

def states(enc: encode.Encoded, voc: vocab.Vocabulary, state: str) -> np.ndarray:
    if state not in STATES:
        raise ValueError(f"неизвестное состояние: {state}")
    if len(enc) == 0:
        return np.zeros(0, dtype=np.int64)
    ids = voc.ids(enc.tokens) - 1
    if state == "token":
        return ids
    return ids * N_ERRORS + (enc.cats[:, _ERR] - 1)

def transitions(s: np.ndarray, n: int) -> tuple[np.ndarray, np.ndarray]:
    s = np.asarray(s, dtype=np.int64)
    edge = np.array([n], dtype=np.int64)
    return np.concatenate((edge, s)), np.concatenate((s, edge))

def transition_weights(lengths: Sequence[int], session_weights: Sequence[float]) -> list[float]:
    if len(lengths) != len(session_weights):
        raise ValueError("у длин и весов разная длина")
    t = [n + 1 if n > 0 else 0 for n in lengths]
    total = sum(t)
    mass = sum(float(w) for w, ti in zip(session_weights, t) if ti)
    if total == 0 or not mass > 0:
        raise ValueError("нет переходов или весов")
    return [float(w) / ti * total / mass if ti else 0.0 for w, ti in zip(session_weights, t)]

def fit_counts(seqs: Sequence[np.ndarray], weights: Sequence[float], n: int) -> np.ndarray:
    if len(seqs) != len(weights):
        raise ValueError("у последовательностей и весов разная длина")
    counts = np.zeros((n + 1, n + 1), dtype=np.float64)
    for s, w in zip(seqs, weights):
        if len(s):
            a, b = transitions(s, n)
            np.add.at(counts, (a, b), float(w))
    return counts

def log_probs(counts: np.ndarray, k: float) -> np.ndarray:
    if not (k > 0 and math.isfinite(k)):
        raise ValueError(f"k должно быть положительным: {k}")
    return np.log(counts + k) - np.log(counts.sum(axis=1, keepdims=True) + k * counts.shape[1])

def transition_range(a: int, b: int, n: int) -> tuple[int, int]:
    return (0 if a == 0 else a + 1), (n + 1 if b == n else b)

def mean_nll(logp: np.ndarray, seqs: Sequence[np.ndarray], weights: Sequence[float] | None = None) -> float:
    n = logp.shape[0] - 1
    if weights is not None and len(weights) != len(seqs):
        raise ValueError("у последовательностей и весов разная длина")
    total, mass = 0.0, 0.0
    for i, s in enumerate(seqs):
        if len(s):
            w = 1.0 if weights is None else float(weights[i])
            a, b = transitions(s, n)
            total += w * float(-logp[a, b].sum())
            mass += w * (len(s) + 1)
    if not mass > 0:
        raise ValueError("нет переходов для выбора k")
    return total / mass

def select_k(counts: np.ndarray, val_seqs: Sequence[np.ndarray], grid: Sequence[float] = K_GRID,
             weights: Sequence[float] | None = None) -> tuple[float, dict[str, float]]:
    table = {repr(float(k)): mean_nll(log_probs(counts, float(k)), val_seqs, weights) for k in sorted(grid)}
    best = min(sorted(grid), key=lambda k: (table[repr(float(k))], k))
    return float(best), table

@dataclass
class Markov:
    state: str
    vocab_size: int
    k: float
    counts: np.ndarray
    _logp: np.ndarray = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        n = n_states(self.vocab_size, self.state)
        if self.counts.shape != (n + 1, n + 1):
            raise ValueError(f"матрица частот {self.counts.shape}, ожидается {(n + 1, n + 1)}")
        self._logp = log_probs(self.counts, self.k)

    @property
    def n(self) -> int:
        return self.counts.shape[0] - 1

    def probs(self) -> np.ndarray:
        return np.exp(self._logp)

    def nll(self, s: np.ndarray) -> np.ndarray:
        a, b = transitions(s, self.n)
        return -self._logp[a, b]

    def score(self, enc: encode.Encoded, voc: vocab.Vocabulary) -> Scored:
        s = states(enc, voc, self.state)
        n = len(s)
        if n == 0:
            return empty(SCORES)
        t = self.nll(s)
        bounds = window_bounds(n)
        means, maxes = [], []
        for a, b in bounds:
            lo, hi = transition_range(a, b, n)
            means.append(float(t[lo:hi].mean()))
            maxes.append(float(t[lo:hi].max()))
        return Scored({"mean_nll": max(means), "max_nll": max(maxes)},
                      {"mean_nll": tuple(means), "max_nll": tuple(maxes)}, tuple(a for a, _ in bounds))

    def counts_bytes(self) -> bytes:
        buf = io.BytesIO()
        np.save(buf, np.ascontiguousarray(self.counts, dtype=np.float64), allow_pickle=False)
        return buf.getvalue()

    def params(self) -> dict:
        return {"format": FORMAT, "state": self.state, "vocab_size": self.vocab_size, "k": self.k,
                "n_states": self.n, "counts_sha256": hashlib.sha256(self.counts_bytes()).hexdigest()}

    @classmethod
    def load(cls, params: dict, counts_bytes: bytes) -> "Markov":
        if params.get("format") != FORMAT:
            raise ValueError(f"формат модели {params.get('format')}, ожидается {FORMAT}")
        if hashlib.sha256(counts_bytes).hexdigest() != params["counts_sha256"]:
            raise ValueError("матрица частот не совпадает с параметрами модели")
        counts = np.load(io.BytesIO(counts_bytes), allow_pickle=False)
        return cls(params["state"], int(params["vocab_size"]), float(params["k"]), counts)

    def params_json(self) -> str:
        return json.dumps(self.params(), sort_keys=True, indent=1) + "\n"
