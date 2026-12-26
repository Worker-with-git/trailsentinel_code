from __future__ import annotations

import hashlib
import random
from collections import defaultdict
from datetime import datetime
from typing import Iterable, Sequence

from sqlalchemy import text
from sqlalchemy.engine import Connection

from .. import cloudtrail as ct
from ..labels import actors
from .catalog import Call

__all__ = ["SAMPLE_CLASSES", "SDK_CLIENTS", "SampleIndex", "token_of", "load"]

SAMPLE_CLASSES = ("persona", "human", "user", "user-other", "agent")

def token_of(e: dict) -> str:
    return f"{e.get('eventSource') or ''}:{ct.event_name(e.get('eventName'))}"

def _order(e: dict) -> tuple[str, str]:
    return (e.get("eventTime") or "", e.get("eventID") or "")

SDK_CLIENTS = ("aws-cli", "boto3")

def _sdk(e: dict) -> bool:
    from ..features import encode
    return encode.client_value(e) in SDK_CLIENTS

class SampleIndex:

    def __init__(self, records: Iterable[dict]):
        self.records = sorted(records, key=_order)
        self.by_token: dict[str, list[dict]] = defaultdict(list)
        self.by_source: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.sdk_token: dict[str, list[dict]] = defaultdict(list)
        self.sdk_source: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for e in self.records:
            key = (e.get("eventSource") or "", e.get("eventCategory") or "Management")
            self.by_token[token_of(e)].append(e)
            self.by_source[key].append(e)
            if _sdk(e):
                self.sdk_token[token_of(e)].append(e)
                self.sdk_source[key].append(e)

    def for_call(self, c: Call, rng: random.Random) -> tuple[dict | None, str]:
        same = self.sdk_token.get(c.token) or self.by_token.get(c.token)
        if same:
            return rng.choice(same), "token"
        key = (c.source, "Data" if c.data else "Management")
        env = self.sdk_source.get(key) or self.by_source.get(key)
        if env:
            return rng.choice(env), "envelope"
        return None, "none"

    def role_identity(self, role_name: str) -> dict | None:
        for e in reversed(self.records):
            ui = e.get("userIdentity") or {}
            if ui.get("type") == "AssumedRole" and actors.role_of(e) == role_name:
                return ui
        return None

    def account(self) -> str:
        accounts = {e.get("recipientAccountId") for e in self.records if e.get("recipientAccountId")}
        if len(accounts) != 1:
            raise ValueError(f"в образцах должен быть один аккаунт, найдено: {len(accounts)}")
        return accounts.pop()

    def user_agents(self, family: str) -> list[str]:
        from ..features import encode
        out = []
        for e in self.records:
            ua = (e.get("userAgent") or "").strip()
            if ua.startswith("["):
                ua = ua[1:-1].strip() if ua.endswith("]") else ua[1:].strip()
            if ua and encode.client_value({"userAgent": ua}) == family and ua not in out:
                out.append(ua)
        return out

    def fingerprint(self) -> str:
        return hashlib.sha256("\n".join(e.get("eventID") or "" for e in self.records).encode()).hexdigest()

_SAMPLES_SQL = text("""
    WITH ranked AS (
        SELECT raw,
               row_number() OVER (PARTITION BY event_source, event_name_base
                                  ORDER BY event_time DESC, event_id COLLATE "C") AS rn_token,
               row_number() OVER (PARTITION BY event_source, event_category
                                  ORDER BY event_time DESC, event_id COLLATE "C") AS rn_source
        FROM events
        WHERE dataset = 'own' AND event_time < :until AND invoked_by IS NULL
          AND coalesce(source_ip, '') NOT LIKE '%.amazonaws.com'
          AND actor_class = ANY(:classes)
    )
    SELECT raw FROM ranked WHERE rn_token <= :per_token OR rn_source <= :per_source
""")

_ROLES_SQL = text("""
    SELECT DISTINCT ON (role_name) raw FROM events
    WHERE dataset = 'own' AND event_time < :until AND invoked_by IS NULL AND role_name = ANY(:roles)
      AND identity_type = 'AssumedRole'
    ORDER BY role_name, event_time DESC, event_id COLLATE "C"
""")

def load(conn: Connection, until: datetime, roles: Sequence[str] = (), per_token: int = 20,
         per_source: int = 20) -> list[dict]:
    rows = conn.execute(_SAMPLES_SQL, {"until": until, "classes": list(SAMPLE_CLASSES), "per_token": per_token,
                                       "per_source": per_source}).all()
    out = {r.raw["eventID"]: r.raw for r in rows}
    if roles:
        for r in conn.execute(_ROLES_SQL, {"until": until, "roles": list(roles)}):
            out.setdefault(r.raw["eventID"], r.raw)
    return list(out.values())
