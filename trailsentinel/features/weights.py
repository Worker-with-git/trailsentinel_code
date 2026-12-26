from __future__ import annotations

import statistics
from typing import Mapping

__all__ = ["CAP", "group_multipliers", "window_weight"]

CAP = 10.0

def group_multipliers(counts: Mapping[str, int], cap: float = CAP) -> dict[str, float]:
    groups = {g: n for g, n in counts.items() if n > 0}
    if not groups:
        raise ValueError("нет групп с сессиями")
    total, k = sum(groups.values()), len(groups)
    raw = {g: total / (k * n) for g, n in groups.items()}
    limit = cap * statistics.median(raw.values())
    capped = {g: min(m, limit) for g, m in raw.items()}
    norm = total / sum(groups[g] * m for g, m in capped.items())
    return {g: capped[g] * norm for g in sorted(capped)}

def window_weight(session_weight: float, n_windows: int) -> float:
    if n_windows < 1:
        raise ValueError("у сессии нет окон")
    return session_weight / n_windows
