from __future__ import annotations

from dataclasses import dataclass

import numpy as np

__all__ = ["SIZE", "STEP", "starts", "Windows", "make"]

SIZE, STEP = 64, 32

def starts(n: int, size: int = SIZE, step: int = STEP) -> list[int]:
    if size < 1 or step < 1:
        raise ValueError("размер окна и шаг — положительные")
    if n <= 0:
        return []
    if n <= size:
        return [0]
    out = list(range(0, n - size + 1, step))
    if out[-1] + size < n:
        out.append(n - size)
    return out

@dataclass(frozen=True)
class Windows:
    ids: np.ndarray
    cats: np.ndarray
    nums: np.ndarray
    mask: np.ndarray
    starts: tuple[int, ...]

    def __len__(self) -> int:
        return len(self.starts)

def make(ids: np.ndarray, cats: np.ndarray, nums: np.ndarray, size: int = SIZE, step: int = STEP) -> Windows:
    n = len(ids)
    if len(cats) != n or len(nums) != n:
        raise ValueError("у токенов, категорий и чисел разная длина")
    s = starts(n, size, step)
    k = len(s)
    w_ids = np.zeros((k, size), dtype=np.int64)
    w_cats = np.zeros((k, size, cats.shape[1] if cats.ndim == 2 else 0), dtype=np.int64)
    w_nums = np.zeros((k, size, nums.shape[1] if nums.ndim == 2 else 0), dtype=np.float32)
    mask = np.zeros((k, size), dtype=bool)
    for j, a in enumerate(s):
        b = min(a + size, n)
        w_ids[j, : b - a] = ids[a:b]
        w_cats[j, : b - a] = cats[a:b]
        w_nums[j, : b - a] = nums[a:b]
        mask[j, : b - a] = True
    return Windows(w_ids, w_cats, w_nums, mask, tuple(s))
