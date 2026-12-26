from __future__ import annotations

from typing import Iterable

from ..labels import actors

__all__ = [
    "KINDS",
    "VARIANTS",
    "DEFAULT_VARIANT",
    "AUTOMATION",
    "SUBJECT_CLASSES",
    "SERVICE_CLASSES",
    "VARIANT_KINDS",
    "via_service",
    "has_subject",
    "kind",
    "in_window",
    "select",
]

KINDS = ("direct", "service", "login", "excluded")
VARIANTS = ("direct", "service", "login")
DEFAULT_VARIANT = "service"
AUTOMATION = frozenset({"agent", "agent-chain", "persona-chain", "ops"})
SUBJECT_CLASSES = frozenset({"persona", "human", "user-other", "user", "unknown"})
SERVICE_CLASSES = frozenset({"aws-service", "ai-mcp"})
VARIANT_KINDS = {
    "direct": frozenset({"direct"}),
    "service": frozenset({"direct", "service"}),
    "login": frozenset({"direct", "service", "login"}),
}

def via_service(e: dict) -> bool:
    return actors.is_service(e) or actors.is_mcp(e)

def has_subject(e: dict) -> bool:
    ui = e.get("userIdentity") or {}
    return bool(ui.get("arn")) and ui.get("type") != "AWSService" and not actors.is_service_linked_role(e)

def kind(e: dict) -> str:
    cls = actors.actor_class(e)
    if cls in AUTOMATION:
        return "excluded"
    if cls in SUBJECT_CLASSES:
        return "service" if via_service(e) else "direct"
    if cls in SERVICE_CLASSES:
        return "service" if has_subject(e) else "excluded"
    if cls == "login-refresh":
        return "login"
    return "excluded"

def in_window(e: dict, window: actors.HumanWindow | None) -> bool:
    return window is None or actors.parse_time(e["eventTime"]) in window

def select(events: Iterable[dict], variant: str = DEFAULT_VARIANT,
           window: actors.HumanWindow | None = None) -> list[dict]:
    if variant not in VARIANT_KINDS:
        raise ValueError(f"неизвестный вариант: {variant} (нужно {', '.join(VARIANTS)})")
    allowed = VARIANT_KINDS[variant]
    return [e for e in events if in_window(e, window) and kind(e) in allowed]
