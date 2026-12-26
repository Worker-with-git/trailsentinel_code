from __future__ import annotations

import math
from dataclasses import asdict, dataclass

from ..features import windows

__all__ = ["Scored", "window_bounds", "empty"]

@dataclass(frozen=True)
class WindowExplanation:
    start: int
    max_event_index: int
    contributions: dict[str, dict[str, float]]

@dataclass(frozen=True)
class Scored:
    session: dict[str, float]
    windows: dict[str, tuple[float, ...]]
    starts: tuple[int, ...]
    explanations: tuple[WindowExplanation, ...] | None = None

    def to_json(self) -> dict:
        out = {"scores": {k: _num(v) for k, v in self.session.items()},
               "windows": {k: [_num(x) for x in v] for k, v in self.windows.items()}}
        if self.explanations is not None:
            out["window_details"] = [asdict(e) for e in self.explanations]
            out["session_window_starts"] = {
                name: self.starts[values.index(self.session[name])] if values else None
                for name, values in self.windows.items()
            }
        return out

def _num(x: float) -> float | None:
    return None if math.isnan(x) else x

def window_bounds(n: int) -> list[tuple[int, int]]:
    return [(a, min(a + windows.SIZE, n)) for a in windows.starts(n)]

def empty(names) -> Scored:
    return Scored({k: math.nan for k in names}, {k: () for k in names}, ())
