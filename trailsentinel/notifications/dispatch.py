from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import httpx
from sqlalchemy import func, insert, select
from sqlalchemy.engine import Connection, Engine

from ..store import db, schema
from .channels import (
    DEFAULT_TIMEOUT_S,
    DeliveryOutcome,
    IncidentNotificationEvent,
    resolve_channel_secret,
    sanitize_error_message,
    send_email,
    send_telegram,
    send_webhook,
)

__all__ = [
    "PRIORITY_ORDER",
    "priority_meets_minimum",
    "is_priority_escalation",
    "allow_private_webhooks_from_env",
    "dispatch_incident_notifications",
    "send_test_notification",
]

PRIORITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3}

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def priority_meets_minimum(priority: str, min_priority: str) -> bool:
    return PRIORITY_ORDER.get(priority, 0) >= PRIORITY_ORDER.get(min_priority, 3)

def is_priority_escalation(old_priority: str | None, new_priority: str | None) -> bool:
    if not old_priority or not new_priority:
        return False
    return PRIORITY_ORDER.get(new_priority, 0) > PRIORITY_ORDER.get(old_priority, 0)

def allow_private_webhooks_from_env(
    environ: Mapping[str, str] | None = None,
    env_file: Path = db.ENV_FILE,
) -> bool:
    env = os.environ if environ is None else environ
    raw = env.get("TRAILSENTINEL_ALLOW_PRIVATE_WEBHOOKS")
    if raw is None:
        raw = db.read_env_file(env_file).get("TRAILSENTINEL_ALLOW_PRIVATE_WEBHOOKS")
    return bool(raw and raw.strip().lower() in {"1", "true", "yes", "on"})

def _send_via_channel(
    channel: Mapping[str, Any],
    ev: IncidentNotificationEvent,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    allow_private_webhooks: bool = False,
    environ: Mapping[str, str] | None = None,
    env_file: Path = db.ENV_FILE,
    transport: httpx.BaseTransport | None = None,
    smtp_factory: Callable[..., Any] | None = None,
    resolver=None,
) -> DeliveryOutcome:
    secret: str | None = None
    try:
        secret = resolve_channel_secret(
            secret_ref=channel.get("secret_ref"),
            secret_value=channel.get("secret_value"),
            environ=environ,
            env_file=env_file,
        )
    except Exception as exc:
        return DeliveryOutcome("failed", error_message=sanitize_error_message(str(exc)))

    ctype = str(channel["channel_type"])
    cfg = dict(channel.get("config_json") or {})
    if ctype == "telegram":
        return send_telegram(cfg, secret, ev, timeout_s=timeout_s, transport=transport)
    if ctype == "email":
        return send_email(cfg, secret, ev, timeout_s=timeout_s, smtp_factory=smtp_factory)
    if ctype == "webhook":
        return send_webhook(
            cfg,
            secret,
            ev,
            timeout_s=timeout_s,
            allow_private=allow_private_webhooks,
            resolver=resolver,
            transport=transport,
        )
    return DeliveryOutcome("failed", error_message=f"неподдерживаемый тип канала: {ctype}")

def _record_delivery(
    conn: Connection,
    *,
    channel_id: int,
    incident_id: int | None,
    event_type: str,
    outcome: DeliveryOutcome,
    now: datetime,
) -> int:
    nd = schema.notification_deliveries
    row = conn.execute(
        insert(nd)
        .values(
            channel_id=channel_id,
            incident_id=incident_id,
            event_type=event_type,
            status=outcome.status,
            http_status=outcome.http_status,
            error_message=outcome.error_message,
            created_at=now,
        )
        .returning(nd.c.id)
    ).one()
    return int(row[0])

def _already_sent(conn: Connection, channel_id: int, incident_id: int, event_type: str) -> bool:
    nd = schema.notification_deliveries
    row = conn.execute(
        select(nd.c.id)
        .where(
            nd.c.channel_id == channel_id,
            nd.c.incident_id == incident_id,
            nd.c.event_type == event_type,
            nd.c.status == "sent",
        )
        .limit(1)
    ).first()
    return row is not None

def _rate_limit_reason(
    conn: Connection,
    *,
    channel_id: int,
    cooldown_minutes: int,
    max_per_hour: int,
    now: datetime,
) -> str | None:
    nd = schema.notification_deliveries
    hour_ago = now - timedelta(hours=1)
    sent_hour = conn.execute(
        select(func.count())
        .select_from(nd)
        .where(
            nd.c.channel_id == channel_id,
            nd.c.status == "sent",
            nd.c.event_type != "test",
            nd.c.created_at >= hour_ago,
        )
    ).scalar_one()
    if int(sent_hour) >= max_per_hour:
        return f"превышен лимит канала ({max_per_hour}/ч)"

    if cooldown_minutes > 0:
        last_sent = conn.execute(
            select(nd.c.created_at)
            .where(
                nd.c.channel_id == channel_id,
                nd.c.status == "sent",
                nd.c.event_type != "test",
            )
            .order_by(nd.c.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        if last_sent is not None and now - last_sent < timedelta(minutes=cooldown_minutes):
            return f"пауза cooldown ({cooldown_minutes} мин)"
    return None

def dispatch_incident_notifications(
    engine: Engine,
    events: Sequence[IncidentNotificationEvent],
    *,
    now: datetime | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    allow_private_webhooks: bool | None = None,
    environ: Mapping[str, str] | None = None,
    env_file: Path = db.ENV_FILE,
    transport: httpx.BaseTransport | None = None,
    smtp_factory: Callable[..., Any] | None = None,
    resolver=None,
) -> dict[str, int]:
    stats = {"sent": 0, "failed": 0, "skipped": 0}
    if not events:
        return stats

    allow_priv = (
        allow_private_webhooks_from_env(environ, env_file)
        if allow_private_webhooks is None
        else allow_private_webhooks
    )
    nc = schema.notification_channels
    with engine.connect() as conn:
        channels = [
            dict(r)
            for r in conn.execute(
                select(nc).where(nc.c.enabled.is_(True)).order_by(nc.c.id.asc())
            ).mappings().all()
        ]
        conn.rollback()
    if not channels:
        return stats

    for ev in events:
        for ch in channels:
            if not priority_meets_minimum(ev.priority, str(ch["min_priority"])):
                continue
            if ev.status == "suppressed" and not bool(ch["notify_on_suppressed"]):
                continue

            ts = now or _utcnow()
            ch_id = int(ch["id"])

            with engine.connect() as conn:
                if ev.incident_id is not None and _already_sent(conn, ch_id, ev.incident_id, ev.event_type):
                    conn.rollback()
                    continue
                limit_reason = _rate_limit_reason(
                    conn,
                    channel_id=ch_id,
                    cooldown_minutes=int(ch["cooldown_minutes"]),
                    max_per_hour=int(ch["max_per_hour"]),
                    now=ts,
                )
                conn.rollback()

            if limit_reason is not None:
                outcome = DeliveryOutcome("skipped", error_message=limit_reason)
            else:
                try:
                    outcome = _send_via_channel(
                        ch,
                        ev,
                        timeout_s=timeout_s,
                        allow_private_webhooks=allow_priv,
                        environ=environ,
                        env_file=env_file,
                        transport=transport,
                        smtp_factory=smtp_factory,
                        resolver=resolver,
                    )
                except Exception as exc:
                    outcome = DeliveryOutcome(
                        "failed",
                        error_message=sanitize_error_message(f"внутренняя ошибка канала: {exc.__class__.__name__}"),
                    )

            with engine.begin() as conn:
                _record_delivery(
                    conn,
                    channel_id=ch_id,
                    incident_id=ev.incident_id,
                    event_type=ev.event_type,
                    outcome=outcome,
                    now=ts,
                )
            stats[outcome.status] = stats.get(outcome.status, 0) + 1

    return stats

def send_test_notification(
    engine: Engine,
    channel_id: int,
    *,
    now: datetime | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    allow_private_webhooks: bool | None = None,
    environ: Mapping[str, str] | None = None,
    env_file: Path = db.ENV_FILE,
    transport: httpx.BaseTransport | None = None,
    smtp_factory: Callable[..., Any] | None = None,
    resolver=None,
) -> dict[str, Any] | None:
    nc = schema.notification_channels
    with engine.connect() as conn:
        row = conn.execute(select(nc).where(nc.c.id == channel_id)).mappings().first()
        conn.rollback()
    if row is None:
        return None
    channel = dict(row)
    allow_priv = (
        allow_private_webhooks_from_env(environ, env_file)
        if allow_private_webhooks is None
        else allow_private_webhooks
    )
    ev = IncidentNotificationEvent(
        event_type="test",
        incident_id=None,
        session_id=None,
        dataset=schema.DATASET_OWN,
        priority=str(channel["min_priority"]),
        previous_priority=None,
        status="open",
        actor_key="trailsentinel:test",
        actor_label="TrailSentinel Test",
        priority_reason="test_delivery",
        signature_summary="test:Ping",
        session_started_at=None,
    )
    ts = now or _utcnow()
    outcome = _send_via_channel(
        channel,
        ev,
        timeout_s=timeout_s,
        allow_private_webhooks=allow_priv,
        environ=environ,
        env_file=env_file,
        transport=transport,
        smtp_factory=smtp_factory,
        resolver=resolver,
    )
    with engine.begin() as conn:
        delivery_id = _record_delivery(
            conn,
            channel_id=channel_id,
            incident_id=None,
            event_type="test",
            outcome=outcome,
            now=ts,
        )
    return {
        "delivery_id": delivery_id,
        "channel_id": channel_id,
        "channel_name": str(channel["name"]),
        "channel_type": str(channel["channel_type"]),
        "status": outcome.status,
        "http_status": outcome.http_status,
        "error_message": outcome.error_message,
        "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
