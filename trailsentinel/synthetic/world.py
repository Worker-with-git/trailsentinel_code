from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Sequence

from sqlalchemy import text
from sqlalchemy.engine import Connection

from ..labels import actors
from . import samples as samples_mod
from .outcomes import Inventory
from .samples import SampleIndex
from .visibility import DataSelector

__all__ = ["USER", "BaseSession", "World", "load_world"]

USER = "user"
_SCP = re.compile(r"service control policy: (arn:aws:organizations::\d{12}:policy/[A-Za-z0-9_/-]+)")
_IPV4 = r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$"

@dataclass
class BaseSession:
    session_id: str
    who: str
    events: list[dict]

    @property
    def start(self) -> datetime:
        return actors.parse_time(self.events[0]["eventTime"])

    @property
    def end(self) -> datetime:
        return actors.parse_time(self.events[-1]["eventTime"])

@dataclass
class World:
    account: str
    samples: SampleIndex
    identities: dict[str, dict]
    addresses: dict[str, list[str]]
    agents: dict[str, list[str]]
    sessions: list[BaseSession]
    inventory: Inventory
    roles: dict[str, str]
    objects: list[tuple[datetime, str, str, str, int]]
    selectors: tuple[DataSelector, ...]
    scp_arn: str | None
    until: datetime
    principals: dict[str, str] = field(default_factory=dict)

    def personas(self) -> list[str]:
        return sorted(w for w in self.identities if w != USER)

    def sandbox_bucket(self) -> str:
        for s in self.selectors:
            if s.resource_type == "AWS::S3::Object":
                return s.prefixes[0].removeprefix("arn:aws:s3:::").rstrip("/")
        raise LookupError("в селекторах нет бакета песочницы")

    def sandbox_function(self) -> str:
        for s in self.selectors:
            if s.resource_type == "AWS::Lambda::Function":
                return s.prefixes[0].rsplit(":function:", 1)[-1]
        raise LookupError("в селекторах нет функции песочницы")

    def objects_at(self, t: datetime, bucket: str) -> dict[str, int]:
        live: dict[str, int] = {}
        for when, b, key, op, size in self.objects:
            if when > t:
                break
            if b != bucket:
                continue
            if op.startswith("Delete"):
                live.pop(key, None)
            else:
                live[key] = size
        return live

_PERSONA_ROLES = text("""
    SELECT DISTINCT role_name FROM events
    WHERE dataset = 'own' AND event_time < :until AND role_name LIKE 'trailsentinel-persona-%'
    ORDER BY role_name
""")

_HABITS = text("""
    SELECT role_name, source_ip, user_agent, count(*) AS n FROM events
    WHERE dataset = 'own' AND event_time >= :since AND event_time < :until AND invoked_by IS NULL
      AND role_name = ANY(:roles) AND actor_class IN ('persona', 'human', 'user', 'user-other')
      AND source_ip ~ :ipv4
    GROUP BY 1, 2, 3 ORDER BY 1, n DESC, 2, 3
""")

_SESSIONS = text("""
    SELECT s.session_id, s.human_task_id, e.raw, e.role_name, e.actor_class, e.is_training
    FROM sessions s JOIN events e ON e.session_id = s.session_id
    WHERE s.dataset = 'own' AND s.started_at >= :start AND s.started_at < :end
      AND EXISTS (SELECT 1 FROM events t WHERE t.session_id = s.session_id AND t.is_training)
      AND (s.human_task_id IS NULL OR e.human_task_id = s.human_task_id)
    ORDER BY s.session_id, e.seq
""")

_NAMES = {
    "buckets": "SELECT DISTINCT request_parameters ->> 'bucketName' FROM events WHERE dataset = 'own' "
               "AND event_time < :until AND event_source = 's3.amazonaws.com' AND error_code IS NULL",
    "functions": "SELECT DISTINCT request_parameters ->> 'functionName' FROM events WHERE dataset = 'own' "
                 "AND event_time < :until AND event_source = 'lambda.amazonaws.com' AND error_code IS NULL",
    "issuers": "SELECT DISTINCT session_issuer_arn FROM events WHERE dataset = 'own' AND event_time < :until",
    "iam_roles": "SELECT DISTINCT request_parameters ->> 'roleName' FROM events WHERE dataset = 'own' "
                 "AND event_time < :until AND event_source = 'iam.amazonaws.com' AND error_code IS NULL",
    "trails": "SELECT DISTINCT coalesce(request_parameters ->> 'name', request_parameters ->> 'trailName') "
              "FROM events WHERE dataset = 'own' AND event_time < :until "
              "AND event_source = 'cloudtrail.amazonaws.com' AND error_code IS NULL",
    "log_groups": "SELECT DISTINCT request_parameters ->> 'logGroupName' FROM events WHERE dataset = 'own' "
                  "AND event_time < :until AND event_source = 'logs.amazonaws.com' AND error_code IS NULL",
    "security_groups": "SELECT DISTINCT request_parameters ->> 'groupId' FROM events WHERE dataset = 'own' "
                       "AND event_time < :until AND event_source = 'ec2.amazonaws.com' AND error_code IS NULL",
}

_OBJECTS = text("""
    SELECT event_time, request_parameters ->> 'bucketName' AS bucket, request_parameters ->> 'key' AS key,
           event_name, coalesce((raw -> 'additionalEventData' ->> 'bytesTransferredIn')::numeric, 0) AS size
    FROM events
    WHERE dataset = 'own' AND event_time < :until AND event_source = 's3.amazonaws.com' AND error_code IS NULL
      AND event_name IN ('PutObject', 'CopyObject', 'CompleteMultipartUpload', 'DeleteObject')
      AND request_parameters ->> 'key' IS NOT NULL
    ORDER BY event_time, event_id COLLATE "C"
""")

_DENIALS = text("""
    SELECT error_message FROM events
    WHERE dataset = 'own' AND event_time < :until AND error_message LIKE '%service control policy:%'
""")

def _names(conn: Connection, key: str, until: datetime) -> list[str]:
    return sorted({r[0] for r in conn.execute(text(_NAMES[key]), {"until": until}) if r[0]})

def _trail_name(value: str) -> str:
    return value.rsplit("trail/", 1)[-1] if value.startswith("arn:") else value

def _function_name(value: str) -> str:
    name = value.rsplit(":function:", 1)[-1] if value.startswith("arn:") else value
    return name.split(":", 1)[0]

def _clean_agent(ua: str) -> tuple[str, str]:
    from ..features import encode
    s = ua.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    return encode.client_value({"userAgent": s}), s

def load_world(conn: Connection, start: datetime, end: datetime, selectors: Sequence[DataSelector]) -> World:
    until = end
    persona_roles = [r[0] for r in conn.execute(_PERSONA_ROLES, {"until": until})]
    roles_wanted = persona_roles + [actors.USER_ROLE]
    idx = SampleIndex(samples_mod.load(conn, until, roles_wanted))
    identities: dict[str, dict] = {}
    principals: dict[str, str] = {}
    for role in roles_wanted:
        ui = idx.role_identity(role)
        if ui is None:
            continue
        who = USER if role == actors.USER_ROLE else role.removeprefix(actors.PERSONA_PREFIX)
        identities[who] = ui
        principals[who] = ui["sessionContext"]["sessionIssuer"]["arn"]
    addresses: dict[str, list[str]] = defaultdict(list)
    agents: dict[str, list[str]] = defaultdict(list)
    ip_count: dict[str, Counter] = defaultdict(Counter)
    ua_count: dict[str, Counter] = defaultdict(Counter)
    for r in conn.execute(_HABITS, {"since": until - timedelta(days=14), "until": until, "roles": roles_wanted,
                                    "ipv4": _IPV4}):
        who = USER if r.role_name == actors.USER_ROLE else r.role_name.removeprefix(actors.PERSONA_PREFIX)
        ip_count[who][r.source_ip] += r.n
        family, ua = _clean_agent(r.user_agent or "")
        if family in ("aws-cli", "boto3"):
            ua_count[who][ua] += r.n
    for who in identities:
        addresses[who] = [ip for ip, _ in sorted(ip_count[who].items(), key=lambda x: (-x[1], x[0]))]
        agents[who] = [ua for ua, _ in sorted(ua_count[who].items(), key=lambda x: (-x[1], x[0]))]
    by_session: dict[str, list] = defaultdict(list)
    for r in conn.execute(_SESSIONS, {"start": start, "end": end}):
        by_session[r.session_id].append(r)
    sessions = []
    for sid in sorted(by_session):
        rows = by_session[sid]
        train = [r for r in rows if r.is_training]
        if not train:
            continue
        first = train[0]
        if first.actor_class == "human":
            who = USER
        elif (first.role_name or "").startswith(actors.PERSONA_PREFIX):
            who = first.role_name.removeprefix(actors.PERSONA_PREFIX)
        else:
            continue
        sessions.append(BaseSession(sid, who, [r.raw for r in rows]))
    roles: dict[str, str] = {}
    for arn in _names(conn, "issuers", until):
        if ":role/" in arn:
            tail = arn.split(":role", 1)[1]
            path, name = tail.rsplit("/", 1)
            roles[name] = path + "/"
    for name in _names(conn, "iam_roles", until):
        roles.setdefault(name, "/")
    inventory = Inventory(buckets=set(_names(conn, "buckets", until)),
                          functions={_function_name(f) for f in _names(conn, "functions", until)},
                          roles=set(roles),
                          trails={_trail_name(t) for t in _names(conn, "trails", until)},
                          log_groups=set(_names(conn, "log_groups", until)),
                          security_groups=set(_names(conn, "security_groups", until)))
    objects = [(r.event_time, r.bucket, r.key, r.event_name, int(r.size or 0))
               for r in conn.execute(_OBJECTS, {"until": until})]
    scp = Counter(m.group(1) for (msg,) in conn.execute(_DENIALS, {"until": until})
                  if (m := _SCP.search(msg or "")))
    scp_arn = sorted(scp.items(), key=lambda x: (-x[1], x[0]))[0][0] if scp else None
    return World(idx.account(), idx, identities, dict(addresses), dict(agents), sessions, inventory, roles, objects,
                 tuple(selectors), scp_arn, until, principals)
