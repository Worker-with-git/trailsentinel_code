from __future__ import annotations

import json
from pathlib import Path

from .labels.human import EVENTS

RUN_HEADER_KEYS = ("session_id", "role_session_name", "persona", "trigger", "started_at")
CALL_KEYS = ("t", "service", "operation")

class JournalError(ValueError):
    pass

def _json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError:
        raise JournalError(f"{path}: не JSON") from None

def _has_text(data: dict, key: str) -> bool:
    return isinstance(data.get(key), str) and bool(data[key])

def read_run_journal(path: Path) -> tuple[dict, list[dict]]:
    records = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            raise JournalError(f"{path}: строка {n} — не JSON") from None
    if not records or not isinstance(records[0], dict) or records[0].get("record") != "session":
        raise JournalError(f"{path}: первая строка — не запись сессии")
    header = records[0]
    missing = [k for k in RUN_HEADER_KEYS if not _has_text(header, k)]
    if missing:
        raise JournalError(f"{path}: в заголовке нет {', '.join(missing)}")
    calls = [r for r in records[1:] if isinstance(r, dict) and r.get("record") == "call"]
    for n, call in enumerate(calls, 1):
        if any(not _has_text(call, k) for k in CALL_KEYS):
            raise JournalError(f"{path}: у вызова {n} нет {', '.join(CALL_KEYS)}")
    return header, calls

def read_marker(path: Path) -> dict:
    data = _json(path)
    if not isinstance(data, dict) or not _has_text(data, "persona"):
        raise JournalError(f"{path}: не маркер тика")
    return data

def check_bot_event(data, path: Path) -> dict:
    if (not isinstance(data, dict) or data.get("event") not in EVENTS
            or not isinstance(data.get("task_id"), str) or not isinstance(data.get("at"), str)):
        raise JournalError(f"{path}: не событие журнала бота")
    return data

def read_bot_event(path: Path) -> dict:
    return check_bot_event(_json(path), path)

def load_journal(root: Path) -> list[dict]:
    return [read_bot_event(p) for p in sorted(Path(root).rglob("*.json"))]

def read_plan(path: Path) -> dict:
    data = _json(path)
    if not isinstance(data, dict) or not _has_text(data, "week") or not isinstance(data.get("tasks"), list):
        raise JournalError(f"{path}: не план недели")
    return data
