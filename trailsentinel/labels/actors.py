from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Sequence

__all__ = [
    "AGENT_ROLE",
    "PERSONA_PREFIX",
    "OPS_PREFIX",
    "USER_ROLE",
    "MCP_SERVICE",
    "SERVICE_LINKED_PATH",
    "ROLE_ARN",
    "CLASSES",
    "TRAINING_CLASSES",
    "HUMAN_BEFORE",
    "HUMAN_AFTER",
    "HUMAN_OPEN_LIMIT",
    "parse_time",
    "HumanWindow",
    "human_window",
    "phase",
    "role_of",
    "assumed_role_name",
    "is_mcp",
    "is_service_linked_role",
    "is_service",
    "actor_class",
    "classify",
    "is_training",
]

AGENT_ROLE = "trailsentinel-agent"
PERSONA_PREFIX = "trailsentinel-persona-"
OPS_PREFIX = "trailsentinel-ops-"
USER_ROLE = "AccountFullAccessRole"
MCP_SERVICE = "aws-mcp.amazonaws.com"
SERVICE_LINKED_PATH = ":role/aws-service-role/"
ROLE_ARN = re.compile(r":assumed-role/([^/]+)/([^/]+)$")

CLASSES = ("agent", "agent-chain", "persona", "persona-chain", "ops", "login-refresh", "ai-mcp",
           "aws-service", "human", "user-other", "user", "unknown")
TRAINING_CLASSES = frozenset({"persona", "human"})

HUMAN_BEFORE = timedelta(minutes=2)
HUMAN_AFTER = timedelta(minutes=5)
HUMAN_OPEN_LIMIT = timedelta(minutes=60)

def parse_time(value: str | datetime) -> datetime:
    dt = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError(f"время без часового пояса: {value}")
    return dt.astimezone(timezone.utc)

@dataclass(frozen=True)
class HumanWindow:
    start: datetime
    end: datetime
    complete: bool

    def __contains__(self, t: datetime) -> bool:
        return self.start <= t <= self.end

def human_window(started: str | datetime, done: str | datetime | None = None) -> HumanWindow:
    s = parse_time(started)
    if done is None:
        return HumanWindow(s - HUMAN_BEFORE, s + HUMAN_OPEN_LIMIT, complete=False)
    d = parse_time(done)
    if d < s:
        raise ValueError(f"«Готово» ({d.isoformat()}) раньше «Начал» ({s.isoformat()})")
    return HumanWindow(s - HUMAN_BEFORE, d + HUMAN_AFTER, complete=True)

def phase(event_time: str | datetime, t0: str | datetime | None) -> str:
    if t0 is None:
        return "setup"
    return "setup" if parse_time(event_time) < parse_time(t0) else "collection"

def role_of(e: dict) -> str:
    m = ROLE_ARN.search((e.get("userIdentity") or {}).get("arn") or "")
    return m.group(1) if m else ""

def assumed_role_name(e: dict) -> str:
    if e.get("eventName") != "AssumeRole":
        return ""
    rp = e.get("requestParameters")
    arn = rp.get("roleArn") if isinstance(rp, dict) else None
    return arn.rsplit("/", 1)[-1] if isinstance(arn, str) else ""

def is_mcp(e: dict) -> bool:
    ui = e.get("userIdentity") or {}
    return (MCP_SERVICE in (e.get("eventSource"), e.get("sourceIPAddress"), ui.get("invokedBy"))
            or e.get("eventType") == "AwsMcpEvent")

def is_service_linked_role(e: dict) -> bool:
    ui = e.get("userIdentity") or {}
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    return SERVICE_LINKED_PATH in (issuer.get("arn") or "")

def is_service(e: dict) -> bool:
    ui = e.get("userIdentity") or {}
    ip = e.get("sourceIPAddress") or ""
    return (ui.get("type") == "AWSService" or "invokedBy" in ui or ip.endswith(".amazonaws.com")
            or is_service_linked_role(e))

def actor_class(e: dict, t0: str | datetime | None = None,
                windows: Sequence[HumanWindow] = ()) -> str:
    role, target = role_of(e), assumed_role_name(e)
    if role == AGENT_ROLE:
        return "agent"
    if target == AGENT_ROLE:
        return "agent-chain"
    if role.startswith(PERSONA_PREFIX):
        return "persona"
    if target.startswith(PERSONA_PREFIX):
        return "persona-chain"
    if role.startswith(OPS_PREFIX):
        return "ops"
    if e.get("eventSource") == "signin.amazonaws.com" and e.get("eventName") == "CreateOAuth2Token":
        return "login-refresh"
    if is_mcp(e):
        return "ai-mcp"
    if is_service(e):
        return "aws-service"
    if role == USER_ROLE:
        if phase(e["eventTime"], t0) == "setup":
            return "user"
        t = parse_time(e["eventTime"])
        return "human" if any(t in w for w in windows) else "user-other"
    return "unknown"

def classify(e: dict, t0: str | datetime | None = None,
             windows: Sequence[HumanWindow] = ()) -> tuple[str, str]:
    return phase(e["eventTime"], t0), actor_class(e, t0, windows)

def is_training(e: dict, t0: str | datetime | None = None,
                windows: Sequence[HumanWindow] = ()) -> bool:
    ph, cls = classify(e, t0, windows)
    return ph == "collection" and cls in TRAINING_CLASSES
