from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Sequence

import numpy as np

__all__ = ["PAD", "UNK", "PAD_ID", "UNK_ID", "MIN_COUNT", "Vocabulary"]

PAD, UNK = "<pad>", "<unk>"
PAD_ID, UNK_ID = 0, 1
MIN_COUNT = 2
FORMAT = 1

@dataclass(frozen=True)
class Vocabulary:
    tokens: tuple[str, ...]
    counts: tuple[int, ...]
    min_count: int = MIN_COUNT
    _index: dict = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if self.tokens[:2] != (PAD, UNK) or len(self.tokens) != len(self.counts):
            raise ValueError("словарь должен начинаться с PAD и UNK, частоты — по каждому токену")
        object.__setattr__(self, "_index", {t: i for i, t in enumerate(self.tokens)})

    @classmethod
    def fit(cls, sequences: Iterable[Sequence[str]], min_count: int = MIN_COUNT) -> "Vocabulary":
        counts = Counter(t for seq in sequences for t in seq)
        kept = sorted((t for t, n in counts.items() if n >= min_count), key=lambda t: (-counts[t], t))
        rare = sum(n for n in counts.values() if n < min_count)
        return cls((PAD, UNK, *kept), (0, rare, *(counts[t] for t in kept)), min_count)

    def __len__(self) -> int:
        return len(self.tokens)

    def __contains__(self, token: str) -> bool:
        return self._index.get(token, UNK_ID) > UNK_ID

    def id(self, token: str) -> int:
        i = self._index.get(token, UNK_ID)
        return i if i > UNK_ID else UNK_ID

    def ids(self, tokens: Sequence[str]) -> np.ndarray:
        return np.fromiter((self.id(t) for t in tokens), dtype=np.int64, count=len(tokens))

    @property
    def rare_tokens(self) -> int:
        return self.counts[UNK_ID]

    def to_dict(self) -> dict:
        return {"format": FORMAT, "min_count": self.min_count, "tokens": list(self.tokens),
                "counts": list(self.counts)}

    @classmethod
    def from_dict(cls, data: dict) -> "Vocabulary":
        if data.get("format") != FORMAT:
            raise ValueError(f"формат словаря {data.get('format')}, ожидается {FORMAT}")
        return cls(tuple(data["tokens"]), tuple(data["counts"]), int(data["min_count"]))

    def canonical(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()
