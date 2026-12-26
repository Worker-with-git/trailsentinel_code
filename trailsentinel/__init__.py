from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

__version__ = "0.1.0"

REPO = Path(__file__).resolve().parents[1]
DATA_DIR = REPO / "data"
T0 = datetime(2026, 11, 19, 17, 25, 49, tzinfo=timezone.utc)
