from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Mapping, Sequence

from . import cloudtrail as ct

__all__ = [
    "ALGORITHM_VERSION",
    "GAP",
    "CAP",
    "END_GAP",
    "END_CAP",
    "END_OPEN",
    "SERVICE_PREFIX",
    "Item",
    "Session",
    "actor_key",
    "key_of_event",
    "order_key",
    "session_id",
    "split",
    "build_key",
    "build",
]

ALGORITHM_VERSION = 1
GAP = timedelta(minutes=30)
CAP = timedelta(hours=12)
END_GAP, END_CAP, END_OPEN = "gap", "cap", "open"
SERVICE_PREFIX = "service:"
ID_LENGTH = 32

def actor_key(*, identity_type: str | None = None, arn: str | None = None, invoked_by: str | None = None,
              principal_id: str | None = None, access_key_id: str | None = None, account_id: str | None = None,
              event_source: str | None = None) -> str:
    if arn:
        return arn
    if invoked_by:
        return SERVICE_PREFIX + invoked_by
    if identity_type == "AWSService":
        return SERVICE_PREFIX + (event_source or "")
    return f"{identity_type or 'Unknown'}:{principal_id or access_key_id or account_id or '-'}"

def key_of_event(e: dict) -> str:
    ui = e.get("userIdentity") or {}
    return actor_key(identity_type=ui.get("type"), arn=ui.get("arn"), invoked_by=ui.get("invokedBy"),
                     principal_id=ui.get("principalId"), access_key_id=ui.get("accessKeyId"),
                     account_id=ui.get("accountId"), event_source=e.get("eventSource"))

@dataclass(frozen=True)
class Item:
    event_time: datetime
    event_id: str
    human_task_id: str | None = None

@dataclass(frozen=True)
class Session:
    session_id: str
    dataset: str
    actor_key: str
    items: tuple[Item, ...]
    end_reason: str
    run_session_id: str | None
    human_task_id: str | None
    task_conflict: bool

    @property
    def started_at(self) -> datetime:
        return self.items[0].event_time

    @property
    def ended_at(self) -> datetime:
        return self.items[-1].event_time

    @property
    def first_event_id(self) -> str:
        return self.items[0].event_id

def order_key(item: Item) -> tuple[datetime, str]:
    return item.event_time, item.event_id

def session_id(dataset: str, key: str, first: Item) -> str:
    t = first.event_time.astimezone(timezone.utc).isoformat()
    return hashlib.sha256("\x1f".join((dataset, key, t, first.event_id)).encode("utf-8")).hexdigest()[:ID_LENGTH]

def split(items: Sequence[Item]) -> list[tuple[list[Item], str | None]]:
    out: list[tuple[list[Item], str | None]] = []
    for item in items:
        if out:
            group = out[-1][0]
            if item.event_time - group[-1].event_time > GAP:
                out[-1] = (group, END_GAP)
            elif item.event_time - group[0].event_time > CAP:
                out[-1] = (group, END_CAP)
            else:
                group.append(item)
                continue
        out.append(([item], None))
    return out

def build_key(dataset: str, key: str, items: Sequence[Item], data_end: datetime,
              runs: Mapping[str, str] | None = None) -> list[Session]:
    run = (runs or {}).get(ct.arn_session_name(key))
    sessions = []
    for group, reason in split(sorted(items, key=order_key)):
        if reason is None:
            reason = END_GAP if data_end - group[-1].event_time > GAP else END_OPEN
        tasks = {i.human_task_id for i in group if i.human_task_id}
        sessions.append(Session(session_id(dataset, key, group[0]), dataset, key, tuple(group), reason, run,
                                next(iter(tasks)) if len(tasks) == 1 else None, len(tasks) > 1))
    return sessions

def build(dataset: str, items_by_key: Mapping[str, Sequence[Item]], data_end: datetime | None = None,
          runs: Mapping[str, str] | None = None) -> list[Session]:
    if data_end is None:
        data_end = max((i.event_time for items in items_by_key.values() for i in items), default=None)
    return [s for key in sorted(items_by_key) if items_by_key[key]
            for s in build_key(dataset, key, items_by_key[key], data_end, runs)]
