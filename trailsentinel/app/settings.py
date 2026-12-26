from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from sqlalchemy import and_, delete, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from ..features import slices
from ..notifications import (
    ALLOWED_ENV_PREFIXES,
    ChannelValidationError,
    mask_secret_hint,
    validate_channel_config,
    validate_secret_ref,
)
from ..store import schema
from . import llm as llm_api

__all__ = [
    "DEFAULT_APP_SETTINGS",
    "ALLOWED_REFRESH_SECONDS",
    "ALLOWED_INCIDENT_MODES",
    "SettingsConflictError",
    "SettingsValidationError",
    "get_app_settings",
    "patch_app_settings",
    "list_users_public",
    "list_channels",
    "get_channel",
    "create_channel",
    "patch_channel",
    "delete_channel",
    "list_deliveries",
    "read_sync_pipeline_status",
    "get_nav_counts",
]

ALLOWED_REFRESH_SECONDS = (0, 15, 30, 60)
ALLOWED_INCIDENT_MODES = ("strict", "sensitive", "all")
DEFAULT_APP_SETTINGS: dict[str, Any] = {
    "ui_auto_refresh_seconds": 30,
    "default_incident_mode": "strict",
    "default_llm_profile": None,
    "default_llm_model": None,
}

class SettingsValidationError(ValueError):
    pass

class SettingsConflictError(ValueError):
    pass

def _iso(dt: datetime | None) -> str | None:
    return slices.iso(dt) if dt is not None else None

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def get_app_settings(conn: Connection) -> dict[str, Any]:
    out = dict(DEFAULT_APP_SETTINGS)
    t = schema.app_settings
    rows = conn.execute(select(t.c.key, t.c.value_json)).all()
    for row in rows:
        if row.key in out:
            out[row.key] = row.value_json
    return out

def patch_app_settings(
    conn: Connection,
    patch: Mapping[str, Any],
    *,
    user_id: int,
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = now or _utcnow()
    updates: dict[str, Any] = {}

    if "ui_auto_refresh_seconds" in patch and patch["ui_auto_refresh_seconds"] is not None:
        sec = int(patch["ui_auto_refresh_seconds"])
        if sec not in ALLOWED_REFRESH_SECONDS:
            raise SettingsValidationError(
                f"ui_auto_refresh_seconds должен быть одним из {ALLOWED_REFRESH_SECONDS}"
            )
        updates["ui_auto_refresh_seconds"] = sec

    if "default_incident_mode" in patch and patch["default_incident_mode"] is not None:
        mode = str(patch["default_incident_mode"]).strip().lower()
        if mode not in ALLOWED_INCIDENT_MODES:
            raise SettingsValidationError(
                f"default_incident_mode должен быть одним из {ALLOWED_INCIDENT_MODES}"
            )
        updates["default_incident_mode"] = mode

    if "default_llm_profile" in patch:
        prof = patch["default_llm_profile"]
        if prof is None or str(prof).strip() == "":
            updates["default_llm_profile"] = None
        else:
            p = str(prof).strip().lower()
            if p not in schema.LLM_PROFILES:
                raise SettingsValidationError("default_llm_profile должен быть cloud-redacted или local-detailed")
            updates["default_llm_profile"] = p

    if "default_llm_model" in patch:
        mod = patch["default_llm_model"]
        if mod is None or str(mod).strip() == "":
            updates["default_llm_model"] = None
        else:
            try:
                updates["default_llm_model"] = llm_api.validate_model_name(str(mod))
            except llm_api.LlmValidationError as exc:
                raise SettingsValidationError(str(exc)) from exc

    t = schema.app_settings
    for key, val in updates.items():
        stmt = pg_insert(t).values(key=key, value_json=val, updated_at=ts, updated_by=user_id)
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=[t.c.key],
                set_={"value_json": stmt.excluded.value_json, "updated_at": ts, "updated_by": user_id},
            )
        )
    return get_app_settings(conn)

def list_users_public(conn: Connection, *, now: datetime | None = None) -> list[dict[str, Any]]:
    ts = now or _utcnow()
    u = schema.app_users
    s = schema.auth_sessions
    active_sess_sq = (
        select(s.c.user_id, func.count().label("active_sessions"))
        .where(s.c.revoked_at.is_(None), s.c.expires_at > ts)
        .group_by(s.c.user_id)
        .subquery()
    )
    rows = conn.execute(
        select(
            u.c.id,
            u.c.username,
            u.c.role,
            u.c.is_active,
            u.c.created_at,
            u.c.disabled_at,
            func.coalesce(active_sess_sq.c.active_sessions, 0).label("active_sessions"),
        )
        .select_from(u.outerjoin(active_sess_sq, active_sess_sq.c.user_id == u.c.id))
        .order_by(u.c.id.asc())
    ).mappings().all()
    return [
        {
            "id": int(r["id"]),
            "username": str(r["username"]),
            "role": str(r["role"]),
            "is_active": bool(r["is_active"]),
            "created_at": _iso(r["created_at"]),
            "disabled_at": _iso(r["disabled_at"]),
            "active_sessions": int(r["active_sessions"]),
        }
        for r in rows
    ]

def _serialize_channel(row: Mapping[str, Any]) -> dict[str, Any]:
    secret_ref = row.get("secret_ref")
    has_inline = bool(row.get("secret_value"))
    if secret_ref:
        source = "env"
        has_secret = True
    elif has_inline:
        source = "inline"
        has_secret = True
    else:
        source = "none"
        has_secret = False
    return {
        "id": int(row["id"]),
        "name": str(row["name"]),
        "channel_type": str(row["channel_type"]),
        "enabled": bool(row["enabled"]),
        "min_priority": str(row["min_priority"]),
        "notify_on_suppressed": bool(row["notify_on_suppressed"]),
        "cooldown_minutes": int(row["cooldown_minutes"]),
        "max_per_hour": int(row["max_per_hour"]),
        "config": dict(row.get("config_json") or {}),
        "has_secret": has_secret,
        "secret_source": source,
        "secret_ref": secret_ref,
        "secret_hint": row.get("secret_hint"),
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
    }

def list_channels(conn: Connection) -> list[dict[str, Any]]:
    nc = schema.notification_channels
    rows = conn.execute(select(nc).order_by(nc.c.id.asc())).mappings().all()
    return [_serialize_channel(r) for r in rows]

def get_channel(conn: Connection, channel_id: int) -> dict[str, Any] | None:
    nc = schema.notification_channels
    row = conn.execute(select(nc).where(nc.c.id == channel_id)).mappings().first()
    return _serialize_channel(row) if row is not None else None

def create_channel(
    conn: Connection,
    *,
    name: str,
    channel_type: str,
    enabled: bool,
    min_priority: str,
    notify_on_suppressed: bool,
    cooldown_minutes: int,
    max_per_hour: int,
    config: Mapping[str, Any],
    secret_ref: str | None,
    secret_value: str | None,
    user_id: int,
    allow_private_webhooks: bool = False,
    resolver=None,
    now: datetime | None = None,
) -> dict[str, Any]:
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 120:
        raise SettingsValidationError("имя канала должно содержать от 1 до 120 символов")
    try:
        clean_cfg = validate_channel_config(
            channel_type,
            config,
            allow_private_webhooks=allow_private_webhooks,
            resolver=resolver,
        )
        clean_ref = validate_secret_ref(secret_ref)
    except ChannelValidationError as exc:
        raise SettingsValidationError(str(exc)) from exc

    clean_inline = secret_value.strip() if isinstance(secret_value, str) and secret_value.strip() else None
    if clean_ref is not None:
        clean_inline = None
        hint = None
    else:
        hint = mask_secret_hint(clean_inline)

    ts = now or _utcnow()
    nc = schema.notification_channels
    try:
        row = conn.execute(
            insert(nc)
            .values(
                name=clean_name,
                channel_type=channel_type,
                enabled=enabled,
                min_priority=min_priority,
                notify_on_suppressed=notify_on_suppressed,
                cooldown_minutes=cooldown_minutes,
                max_per_hour=max_per_hour,
                config_json=clean_cfg,
                secret_ref=clean_ref,
                secret_value=clean_inline,
                secret_hint=hint,
                created_at=ts,
                updated_at=ts,
                updated_by=user_id,
            )
            .returning(nc)
        ).mappings().one()
    except IntegrityError as exc:
        raise SettingsConflictError(f"канал с именем {clean_name!r} уже существует") from exc
    return _serialize_channel(row)

def patch_channel(
    conn: Connection,
    channel_id: int,
    *,
    patch: Mapping[str, Any],
    user_id: int,
    allow_private_webhooks: bool = False,
    resolver=None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    nc = schema.notification_channels
    existing = conn.execute(select(nc).where(nc.c.id == channel_id)).mappings().first()
    if existing is None:
        return None

    updates: dict[str, Any] = {"updated_at": now or _utcnow(), "updated_by": user_id}
    if "name" in patch and patch["name"] is not None:
        clean_name = str(patch["name"]).strip()
        if not clean_name or len(clean_name) > 120:
            raise SettingsValidationError("имя канала должно содержать от 1 до 120 символов")
        updates["name"] = clean_name
    for flag in ("enabled", "notify_on_suppressed"):
        if flag in patch and patch[flag] is not None:
            updates[flag] = bool(patch[flag])
    if "min_priority" in patch and patch["min_priority"] is not None:
        updates["min_priority"] = str(patch["min_priority"])
    if "cooldown_minutes" in patch and patch["cooldown_minutes"] is not None:
        updates["cooldown_minutes"] = int(patch["cooldown_minutes"])
    if "max_per_hour" in patch and patch["max_per_hour"] is not None:
        updates["max_per_hour"] = int(patch["max_per_hour"])
    if "config" in patch and patch["config"] is not None:
        try:
            updates["config_json"] = validate_channel_config(
                str(existing["channel_type"]),
                patch["config"],
                allow_private_webhooks=allow_private_webhooks,
                resolver=resolver,
            )
        except ChannelValidationError as exc:
            raise SettingsValidationError(str(exc)) from exc

    if patch.get("clear_secret"):
        updates["secret_ref"] = None
        updates["secret_value"] = None
        updates["secret_hint"] = None
    elif "secret_ref" in patch and patch["secret_ref"] is not None and str(patch["secret_ref"]).strip():
        try:
            updates["secret_ref"] = validate_secret_ref(str(patch["secret_ref"]))
        except ChannelValidationError as exc:
            raise SettingsValidationError(str(exc)) from exc
        updates["secret_value"] = None
        updates["secret_hint"] = None
    elif "secret_value" in patch and patch["secret_value"] is not None and str(patch["secret_value"]).strip():
        val = str(patch["secret_value"]).strip()
        updates["secret_ref"] = None
        updates["secret_value"] = val
        updates["secret_hint"] = mask_secret_hint(val)

    try:
        row = conn.execute(
            update(nc).where(nc.c.id == channel_id).values(**updates).returning(nc)
        ).mappings().one()
    except IntegrityError as exc:
        raise SettingsConflictError("канал с таким именем уже существует") from exc
    return _serialize_channel(row)

def delete_channel(conn: Connection, channel_id: int) -> bool:
    nc = schema.notification_channels
    res = conn.execute(delete(nc).where(nc.c.id == channel_id))
    return bool(res.rowcount)

def list_deliveries(
    conn: Connection,
    *,
    channel_id: int | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    nd = schema.notification_deliveries
    nc = schema.notification_channels
    q = (
        select(
            nd.c.id,
            nd.c.channel_id,
            nc.c.name.label("channel_name"),
            nc.c.channel_type,
            nd.c.incident_id,
            nd.c.event_type,
            nd.c.status,
            nd.c.http_status,
            nd.c.error_message,
            nd.c.created_at,
        )
        .select_from(nd.join(nc, nd.c.channel_id == nc.c.id))
        .order_by(nd.c.created_at.desc(), nd.c.id.desc())
        .limit(min(max(1, limit), 200))
    )
    if channel_id is not None:
        q = q.where(nd.c.channel_id == channel_id)
    rows = conn.execute(q).mappings().all()
    return [
        {
            "id": int(r["id"]),
            "channel_id": int(r["channel_id"]),
            "channel_name": str(r["channel_name"]),
            "channel_type": str(r["channel_type"]),
            "incident_id": int(r["incident_id"]) if r["incident_id"] is not None else None,
            "event_type": str(r["event_type"]),
            "status": str(r["status"]),
            "http_status": int(r["http_status"]) if r["http_status"] is not None else None,
            "error_message": r["error_message"],
            "created_at": _iso(r["created_at"]),
        }
        for r in rows
    ]

def read_sync_pipeline_status(data_dir: Path) -> dict[str, Any] | None:
    path = Path(data_dir) / "sync" / "status.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None

    def _brief(attempt: Any) -> dict[str, Any] | None:
        if not isinstance(attempt, dict):
            return None
        return {
            "status": attempt.get("status"),
            "mode": attempt.get("mode") or "full",
            "reason": attempt.get("reason"),
            "error": attempt.get("error"),
            "trigger": attempt.get("trigger"),
            "started_at": attempt.get("started_at"),
            "finished_at": attempt.get("finished_at"),
            "import": attempt.get("import"),
        }

    return {
        "last": _brief(doc.get("last")),
        "last_ok": _brief(doc.get("last_ok")),
        "last_fast_ok": _brief(doc.get("last_fast_ok")),
        "last_ops_ok": doc.get("last_ops_ok"),
    }

def get_nav_counts(conn: Connection, *, worker_name: str, dataset: str = schema.DATASET_OWN) -> dict[str, Any]:
    ws = schema.worker_state
    row = conn.execute(select(ws.c.bundle_sha256, ws.c.ready, ws.c.last_heartbeat).where(ws.c.worker_name == worker_name)).mappings().first()
    bundle_sha = str(row["bundle_sha256"]) if row and row["bundle_sha256"] else None
    inc = schema.incidents
    conds = [inc.c.dataset == dataset, inc.c.status.in_(["open", "acknowledged"])]
    if bundle_sha:
        conds.append(inc.c.bundle_sha256 == bundle_sha)
    counts = conn.execute(
        select(
            func.count().filter(inc.c.priority == "high").label("active_high"),
            func.count().filter(inc.c.priority == "medium").label("active_medium"),
            func.count().label("active_total"),
        ).where(and_(*conds))
    ).mappings().one()
    return {
        "active_high": int(counts["active_high"] or 0),
        "active_medium": int(counts["active_medium"] or 0),
        "active_total": int(counts["active_total"] or 0),
        "worker_ready": bool(row["ready"]) if row else False,
        "worker_heartbeat": _iso(row["last_heartbeat"]) if row else None,
        "allowed_env_prefixes": list(ALLOWED_ENV_PREFIXES),
    }
