from __future__ import annotations

import base64
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import and_, desc, func, insert, or_, select, text, tuple_, update
from sqlalchemy.engine import Connection

from ..features import slices
from ..store import schema
from ..worker import detector, runner

__all__ = [
    "PRIORITY_EXPLANATIONS",
    "GROUPING_WINDOW",
    "MAX_LIST_LIMIT",
    "DEFAULT_LIST_LIMIT",
    "CursorError",
    "encode_cursor",
    "decode_cursor",
    "priority_explanation",
    "get_health",
    "get_status",
    "list_events",
    "get_event",
    "list_sessions",
    "get_session",
    "list_incidents",
    "get_incident",
    "patch_incident",
    "list_suppressions",
    "create_suppression",
    "deactivate_suppression",
]

DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200
DEFAULT_SESSION_EVENTS_LIMIT = 500
MAX_SESSION_EVENTS_LIMIT = 2000
GROUPING_WINDOW = timedelta(hours=24)

PRIORITY_RANK = {"high": 3, "medium": 2, "low": 1}

PRIORITY_EXPLANATIONS: dict[str, str] = {
    "both_models_005": "Обе модели (LSTM-AE и Марков-1) превысили строгий порог 0,5 %",
    "both_models_01_and_one_005": "Согласие обеих моделей (≥ 1 %) и превышение строгого порога 0,5 %",
    "both_models_01": "Согласие обеих моделей (LSTM-AE и Марков-1) по порогу 1 %",
    "lstm_005": "Превышение строгого порога 0,5 % моделью LSTM-AE",
    "markov_005": "Превышение строгого порога 0,5 % моделью Марков-1",
    "lstm_01": "Превышение чувствительного порога 1 % только моделью LSTM-AE",
    "markov_01": "Превышение чувствительного порога 1 % только моделью Марков-1",
    "rules_r1_r2": "Сработали правила R1 и R2 (обучаемые модели ниже порога)",
    "rules_r1": "Сработало правило R1 (обучаемые модели ниже порога)",
    "rules_r2": "Сработало правило R2 (обучаемые модели ниже порога)",
}

class CursorError(ValueError):
    pass

def _iso(dt: datetime | None) -> str | None:
    return slices.iso(dt) if dt is not None else None

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

def encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

def decode_cursor(cursor: str) -> dict[str, Any]:
    if not cursor or len(cursor) > 512:
        raise CursorError("некорректный курсор пагинации")
    pad = "=" * ((4 - len(cursor) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((cursor + pad).encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CursorError("некорректный курсор пагинации") from exc
    if not isinstance(obj, dict):
        raise CursorError("некорректный курсор пагинации")
    return obj

def _parse_iso_dt(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise CursorError("некорректная метка времени в курсоре")
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise CursorError("некорректная метка времени в курсоре") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def _actor_display_map(conn: Connection) -> dict[str, str]:
    ap = schema.actor_profiles
    rows = conn.execute(
        select(ap.c.principal_key, ap.c.display_name).where(ap.c.display_name.is_not(None))
    ).all()
    return {str(r.principal_key): str(r.display_name) for r in rows if r.display_name}

def _actor_label(actor_key: str, display_map: dict[str, str]) -> str:
    pkey = detector.canonical_principal(actor_key)
    return display_map.get(pkey) or detector.default_principal_label(pkey)

def priority_explanation(reason: str | None) -> str | None:
    if not reason:
        return None
    if reason.endswith("|actor_sensitive"):
        base = reason.removesuffix("|actor_sensitive")
        return f"{PRIORITY_EXPLANATIONS.get(base, base)} (повышено по профилю субъекта: чувствительный 1 %)"
    if reason.endswith("|actor_custom"):
        base = reason.removesuffix("|actor_custom")
        return f"{PRIORITY_EXPLANATIONS.get(base, base)} (по персональным порогам субъекта)"
    return PRIORITY_EXPLANATIONS.get(reason, reason)

def _active_bundle_sha(conn: Connection, worker_name: str) -> str | None:
    ws = schema.worker_state
    row = conn.execute(
        select(ws.c.bundle_sha256).where(ws.c.worker_name == worker_name)
    ).first()
    if row and row[0]:
        return str(row[0])
    sc = schema.session_scores
    latest = conn.execute(
        select(sc.c.bundle_sha256).order_by(sc.c.scored_at.desc()).limit(1)
    ).first()
    return str(latest[0]) if latest and latest[0] else None

def _event_token(event_source: str | None, event_name_base: str | None) -> str:
    return f"{event_source or ''}:{event_name_base or ''}"

def get_health(conn: Connection, worker_name: str) -> dict[str, Any]:
    conn.execute(text("SELECT 1"))
    ws = schema.worker_state
    row = conn.execute(select(ws.c.ready).where(ws.c.worker_name == worker_name)).first()
    worker_ready = bool(row[0]) if row is not None else False
    return {
        "status": "ok" if worker_ready else "degraded",
        "db": "ok",
        "worker_ready": worker_ready,
    }

def _read_sync_summary(data_dir: Path) -> dict[str, Any] | None:
    path = data_dir / "sync" / "status.json"
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    last = raw.get("last") if isinstance(raw.get("last"), dict) else None
    last_ok = raw.get("last_ok") if isinstance(raw.get("last_ok"), dict) else None

    def _pick(item: dict[str, Any] | None) -> dict[str, Any] | None:
        if item is None:
            return None
        return {
            "status": item.get("status"),
            "trigger": item.get("trigger"),
            "started_at": item.get("started_at"),
            "finished_at": item.get("finished_at"),
            "reason": item.get("reason"),
        }

    return {"last": _pick(last), "last_ok": _pick(last_ok)}

def get_status(conn: Connection, *, worker_name: str, data_dir: Path) -> dict[str, Any]:
    now = _utcnow()
    ws = schema.worker_state
    wrow = conn.execute(select(ws).where(ws.c.worker_name == worker_name)).mappings().first()

    worker_block: dict[str, Any]
    post_cut: dict[str, Any] | None = None
    bundle_sha: str | None = None

    if wrow is None:
        worker_block = {
            "worker_name": worker_name,
            "ready": False,
            "validation_error": "worker ещё не запускался (нет записи в worker_state)",
            "bundle_sha256": None,
            "slice_name": None,
            "slice_sha256": None,
            "ip_ranges_sha256": None,
            "models": None,
            "started_at": None,
            "last_heartbeat": None,
            "last_run_at": None,
            "checkpoint_at": None,
            "checkpoint_session_id": None,
            "scored_sessions": 0,
            "incidents_created": 0,
            "incidents_suppressed": 0,
            "updated_at": None,
        }
    else:
        bundle_sha = wrow["bundle_sha256"]
        models_json = wrow["models_json"]
        worker_block = {
            "worker_name": wrow["worker_name"],
            "ready": bool(wrow["ready"]),
            "validation_error": wrow["validation_error"],
            "bundle_sha256": bundle_sha,
            "slice_name": wrow["slice_name"],
            "slice_sha256": wrow["slice_sha256"],
            "ip_ranges_sha256": wrow["ip_ranges_sha256"],
            "models": models_json,
            "started_at": _iso(wrow["started_at"]),
            "last_heartbeat": _iso(wrow["last_heartbeat"]),
            "last_run_at": _iso(wrow["last_run_at"]),
            "checkpoint_at": _iso(wrow["checkpoint_at"]),
            "checkpoint_session_id": wrow["checkpoint_session_id"],
            "scored_sessions": int(wrow["scored_sessions"] or 0),
            "incidents_created": int(wrow["incidents_created"] or 0),
            "incidents_suppressed": int(wrow["incidents_suppressed"] or 0),
            "updated_at": _iso(wrow["updated_at"]),
        }
        slice_cut = models_json.get("slice_cut") if isinstance(models_json, dict) else None
        if bundle_sha and slice_cut:
            post_cut = runner.post_cut_summary(conn, bundle_sha, str(slice_cut), dataset=schema.DATASET_OWN)

    ds_rows = conn.execute(
        text("""
            SELECT dataset,
                   count(*) AS sessions,
                   coalesce(sum(events), 0) AS events,
                   min(started_at) AS first_at,
                   max(ended_at) AS last_at,
                   count(*) FILTER (WHERE end_reason = 'open') AS open_sessions
              FROM sessions
             GROUP BY dataset
             ORDER BY dataset
        """)
    ).mappings().all()
    datasets = {
        r["dataset"]: {
            "sessions": int(r["sessions"]),
            "events": int(r["events"]),
            "first_at": _iso(r["first_at"]),
            "last_at": _iso(r["last_at"]),
            "open_sessions": int(r["open_sessions"]),
        }
        for r in ds_rows
    }

    f_row = conn.execute(
        text("""
            SELECT count(*) AS total_files,
                   count(*) FILTER (WHERE status <> 'ok') AS error_files,
                   max(imported_at) AS last_imported_at
              FROM ingest_files
        """)
    ).mappings().one()

    inc_summary = _incidents_summary(conn, dataset=schema.DATASET_OWN, bundle_sha=bundle_sha)

    sr = schema.suppression_rules
    sup_row = conn.execute(
        select(
            func.count().label("total"),
            func.count().filter(and_(sr.c.is_active.is_(True), sr.c.expires_at > now)).label("active"),
        ).select_from(sr)
    ).mappings().one()

    return {
        "generated_at": _iso(now),
        "worker": worker_block,
        "post_cut_summary": post_cut,
        "storage": {
            "datasets": datasets,
            "ingest_files": {
                "total": int(f_row["total_files"]),
                "errors": int(f_row["error_files"]),
                "last_imported_at": _iso(f_row["last_imported_at"]),
            },
        },
        "incidents": inc_summary,
        "suppressions": {
            "total": int(sup_row["total"]),
            "active": int(sup_row["active"]),
        },
        "sync": _read_sync_summary(data_dir),
    }

def _serialize_event_row(r: Any) -> dict[str, Any]:
    return {
        "dataset": r["dataset"],
        "event_id": r["event_id"],
        "event_time": _iso(r["event_time"]),
        "token": _event_token(r["event_source"], r["event_name_base"]),
        "event_source": r["event_source"],
        "event_name": r["event_name"],
        "event_name_base": r["event_name_base"],
        "aws_region": r["aws_region"],
        "event_category": r["event_category"],
        "event_type": r["event_type"],
        "read_only": r["read_only"],
        "management_event": r["management_event"],
        "identity_type": r["identity_type"],
        "identity_arn": r["identity_arn"],
        "role_name": r["role_name"],
        "role_session_name": r["role_session_name"],
        "invoked_by": r["invoked_by"],
        "source_ip": r["source_ip"],
        "user_agent": r["user_agent"],
        "error_code": r["error_code"],
        "error_class": r["error_class"],
        "actor_class": r["actor_class"],
        "phase": r["phase"],
        "is_training": r["is_training"],
        "session_id": r["session_id"],
        "seq": r["seq"],
    }

def list_events(
    conn: Connection,
    *,
    dataset: str = schema.DATASET_OWN,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    actor: str | None = None,
    token: str | None = None,
    event_source: str | None = None,
    event_name: str | None = None,
    aws_region: str | None = None,
    has_error: bool | None = None,
    error_code: str | None = None,
    error_class: str | None = None,
    read_only: bool | None = None,
    session_id: str | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    e = schema.events
    lim = max(1, min(int(limit), MAX_LIST_LIMIT))
    conds = []

    if dataset and dataset != "all":
        conds.append(e.c.dataset == dataset)
    if from_time is not None:
        conds.append(e.c.event_time >= from_time)
    if to_time is not None:
        conds.append(e.c.event_time <= to_time)
    if session_id:
        conds.append(e.c.session_id == session_id)
    if event_source:
        conds.append(e.c.event_source == event_source.strip())
    if event_name:
        conds.append(or_(e.c.event_name == event_name.strip(), e.c.event_name_base == event_name.strip()))
    if aws_region:
        conds.append(e.c.aws_region == aws_region.strip())
    if has_error is True:
        conds.append(e.c.error_code.is_not(None))
    elif has_error is False:
        conds.append(e.c.error_code.is_(None))
    if error_code:
        conds.append(e.c.error_code == error_code.strip())
    if error_class:
        conds.append(e.c.error_class == error_class.strip())
    if read_only is not None:
        conds.append(e.c.read_only.is_(read_only))
    if actor and actor.strip():
        pat = f"%{_escape_like(actor.strip())}%"
        conds.append(
            or_(
                e.c.role_name.ilike(pat, escape="\\"),
                e.c.identity_arn.ilike(pat, escape="\\"),
                e.c.role_session_name.ilike(pat, escape="\\"),
                e.c.principal_id.ilike(pat, escape="\\"),
            )
        )
    if token and token.strip():
        tok = token.strip()
        if ":" in tok and not any(ch in tok for ch in ("%", "_", "*")):
            src_part, _, name_part = tok.partition(":")
            if "." in src_part:
                conds.append(and_(e.c.event_source == src_part, e.c.event_name_base == name_part))
            else:
                pat = f"%{_escape_like(tok)}%"
                conds.append((e.c.event_source + ":" + e.c.event_name_base).ilike(pat, escape="\\"))
        else:
            pat = f"%{_escape_like(tok)}%"
            conds.append((e.c.event_source + ":" + e.c.event_name_base).ilike(pat, escape="\\"))

    if session_id:
        if cursor:
            cur = decode_cursor(cursor)
            if "seq" not in cur or "event_id" not in cur:
                raise CursorError("курсор не соответствует сортировке по сессии")
            c_seq = int(cur["seq"])
            c_eid = str(cur["event_id"])
            conds.append(tuple_(func.coalesce(e.c.seq, 0), e.c.event_id) > (c_seq, c_eid))
        order = (func.coalesce(e.c.seq, 0).asc(), e.c.event_id.asc())
    else:
        if cursor:
            cur = decode_cursor(cursor)
            if "t" not in cur or "event_id" not in cur:
                raise CursorError("курсор не соответствует сортировке по времени")
            c_t = _parse_iso_dt(cur["t"])
            c_eid = str(cur["event_id"])
            conds.append(tuple_(e.c.event_time, e.c.event_id) < (c_t, c_eid))
        order = (e.c.event_time.desc(), e.c.event_id.desc())

    stmt = (
        select(
            e.c.dataset,
            e.c.event_id,
            e.c.event_time,
            e.c.event_source,
            e.c.event_name,
            e.c.event_name_base,
            e.c.aws_region,
            e.c.event_category,
            e.c.event_type,
            e.c.read_only,
            e.c.management_event,
            e.c.identity_type,
            e.c.identity_arn,
            e.c.role_name,
            e.c.role_session_name,
            e.c.invoked_by,
            e.c.source_ip,
            e.c.user_agent,
            e.c.error_code,
            e.c.error_class,
            e.c.actor_class,
            e.c.phase,
            e.c.is_training,
            e.c.session_id,
            e.c.seq,
        )
        .where(*conds)
        .order_by(*order)
        .limit(lim + 1)
    )
    rows = conn.execute(stmt).mappings().all()
    has_more = len(rows) > lim
    page = rows[:lim]

    next_cursor: str | None = None
    if has_more and page:
        last = page[-1]
        if session_id:
            next_cursor = encode_cursor({"seq": int(last["seq"] or 0), "event_id": last["event_id"]})
        else:
            next_cursor = encode_cursor({"t": _iso(last["event_time"]), "event_id": last["event_id"]})

    return {
        "items": [_serialize_event_row(r) for r in page],
        "limit": lim,
        "has_more": has_more,
        "next_cursor": next_cursor,
    }

def get_event(conn: Connection, *, dataset: str, event_id: str) -> dict[str, Any] | None:
    e = schema.events
    row = conn.execute(
        select(e).where(e.c.dataset == dataset, e.c.event_id == event_id)
    ).mappings().first()
    if row is None:
        return None

    es = schema.event_sources
    inf = schema.ingest_files
    src_rows = conn.execute(
        select(
            es.c.source,
            es.c.run_id,
            es.c.content_sha256,
            es.c.imported_at,
            inf.c.path.label("relative_path"),
        )
        .select_from(es.outerjoin(inf, es.c.file_id == inf.c.id))
        .where(es.c.dataset == dataset, es.c.event_id == event_id)
        .order_by(es.c.source.asc(), es.c.file_id.asc())
    ).mappings().all()

    out = _serialize_event_row(row)
    out.update(
        {
            "principal_id": row["principal_id"],
            "account_id": row["account_id"],
            "access_key_id": row["access_key_id"],
            "session_issuer_arn": row["session_issuer_arn"],
            "error_message": row["error_message"],
            "request_id": row["request_id"],
            "recipient_account_id": row["recipient_account_id"],
            "shared_event_id": row["shared_event_id"],
            "run_session_id": row["run_session_id"],
            "human_task_id": row["human_task_id"],
            "exclude_reason": row["exclude_reason"],
            "raw_sha256": row["raw_sha256"],
            "request_parameters": row["request_parameters"],
            "response_elements": row["response_elements"],
            "resources": row["resources"],
            "raw": row["raw"],
            "sources": [
                {
                    "source": sr["source"],
                    "run_id": sr["run_id"],
                    "content_sha256": sr["content_sha256"],
                    "imported_at": _iso(sr["imported_at"]),
                    "relative_path": sr["relative_path"],
                }
                for sr in src_rows
            ],
        }
    )
    return out

def _serialize_score_summary(r: Any) -> dict[str, Any] | None:
    if r["score_id"] is None:
        return None
    return {
        "bundle_sha256": r["score_bundle_sha256"],
        "event_count": r["score_event_count"],
        "filtered_event_count": r["filtered_event_count"],
        "skipped_empty": bool(r["skipped_empty"]),
        "scored_at": _iso(r["scored_at"]),
        "lstm_mean": r["lstm_mean"],
        "lstm_max": r["lstm_max"],
        "lstm_thr_01": r["lstm_thr_01"],
        "lstm_thr_005": r["lstm_thr_005"],
        "lstm_alert_01": bool(r["lstm_alert_01"]),
        "lstm_alert_005": bool(r["lstm_alert_005"]),
        "markov_mean": r["markov_mean"],
        "markov_max": r["markov_max"],
        "markov_thr_01": r["markov_thr_01"],
        "markov_thr_005": r["markov_thr_005"],
        "markov_alert_01": bool(r["markov_alert_01"]),
        "markov_alert_005": bool(r["markov_alert_005"]),
        "r1_count": int(r["r1_count"] or 0),
        "r2_count": int(r["r2_count"] or 0),
        "r3_count": int(r["r3_count"] or 0),
        "r1_alert": bool(r["r1_alert"]),
        "r2_alert": bool(r["r2_alert"]),
        "r3_alert": bool(r["r3_alert"]),
        "priority": r["score_priority"],
        "priority_reason": r["score_priority_reason"],
        "priority_explanation": priority_explanation(r["score_priority_reason"]),
        "threshold_tier": r["score_threshold_tier"],
        "signature_hash": r["score_signature_hash"],
        "signature_summary": r["score_signature_summary"],
    }

def list_sessions(
    conn: Connection,
    *,
    worker_name: str,
    dataset: str = schema.DATASET_OWN,
    actor: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    end_reason: str | None = None,
    priority: str | None = None,
    threshold_tier: str | None = None,
    r3_alert: bool | None = None,
    r3_only: bool | None = None,
    scored_only: bool | None = None,
    has_incident: bool | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    s = schema.sessions
    sc = schema.session_scores
    inc = schema.incidents
    lim = max(1, min(int(limit), MAX_LIST_LIMIT))
    bundle_sha = _active_bundle_sha(conn, worker_name)

    sc_join = (
        and_(sc.c.session_id == s.c.session_id, sc.c.bundle_sha256 == bundle_sha)
        if bundle_sha
        else (sc.c.session_id == s.c.session_id)
    )
    inc_join = (
        and_(inc.c.session_id == s.c.session_id, inc.c.bundle_sha256 == bundle_sha)
        if bundle_sha
        else (inc.c.session_id == s.c.session_id)
    )

    conds = []
    if dataset and dataset != "all":
        conds.append(s.c.dataset == dataset)
    if actor and actor.strip():
        conds.append(s.c.actor_key.ilike(f"%{_escape_like(actor.strip())}%", escape="\\"))
    if from_time is not None:
        conds.append(s.c.started_at >= from_time)
    if to_time is not None:
        conds.append(s.c.started_at <= to_time)
    if end_reason:
        conds.append(s.c.end_reason == end_reason)
    if priority == "none":
        conds.append(sc.c.priority.is_(None))
    elif priority:
        conds.append(sc.c.priority == priority)
    if threshold_tier:
        conds.append(sc.c.threshold_tier == threshold_tier)
    if r3_alert is True:
        conds.append(sc.c.r3_alert.is_(True))
    elif r3_alert is False:
        conds.append(or_(sc.c.r3_alert.is_(False), sc.c.r3_alert.is_(None)))
    if r3_only is True:
        conds.append(and_(sc.c.r3_alert.is_(True), sc.c.priority.is_(None)))
    if scored_only is True:
        conds.append(sc.c.id.is_not(None))
    if has_incident is True:
        conds.append(inc.c.id.is_not(None))
    elif has_incident is False:
        conds.append(inc.c.id.is_(None))

    if cursor:
        cur = decode_cursor(cursor)
        if "t" not in cur or "session_id" not in cur:
            raise CursorError("курсор не соответствует сортировке сессий")
        c_t = _parse_iso_dt(cur["t"])
        c_sid = str(cur["session_id"])
        conds.append(tuple_(s.c.started_at, s.c.session_id) < (c_t, c_sid))

    stmt = (
        select(
            s.c.session_id,
            s.c.dataset,
            s.c.actor_key,
            s.c.started_at,
            s.c.ended_at,
            s.c.events,
            s.c.first_event_id,
            s.c.end_reason,
            s.c.run_session_id,
            s.c.human_task_id,
            sc.c.id.label("score_id"),
            sc.c.bundle_sha256.label("score_bundle_sha256"),
            sc.c.event_count.label("score_event_count"),
            sc.c.filtered_event_count,
            sc.c.skipped_empty,
            sc.c.scored_at,
            sc.c.lstm_mean,
            sc.c.lstm_max,
            sc.c.lstm_thr_01,
            sc.c.lstm_thr_005,
            sc.c.lstm_alert_01,
            sc.c.lstm_alert_005,
            sc.c.markov_mean,
            sc.c.markov_max,
            sc.c.markov_thr_01,
            sc.c.markov_thr_005,
            sc.c.markov_alert_01,
            sc.c.markov_alert_005,
            sc.c.r1_count,
            sc.c.r2_count,
            sc.c.r3_count,
            sc.c.r1_alert,
            sc.c.r2_alert,
            sc.c.r3_alert,
            sc.c.priority.label("score_priority"),
            sc.c.priority_reason.label("score_priority_reason"),
            sc.c.threshold_tier.label("score_threshold_tier"),
            sc.c.signature_hash.label("score_signature_hash"),
            sc.c.signature_summary.label("score_signature_summary"),
            inc.c.id.label("incident_id"),
            inc.c.status.label("incident_status"),
            inc.c.priority.label("incident_priority"),
        )
        .select_from(s.outerjoin(sc, sc_join).outerjoin(inc, inc_join))
        .where(*conds)
        .order_by(s.c.started_at.desc(), s.c.session_id.desc())
        .limit(lim + 1)
    )

    rows = conn.execute(stmt).mappings().all()
    has_more = len(rows) > lim
    page = rows[:lim]
    next_cursor = (
        encode_cursor({"t": _iso(page[-1]["started_at"]), "session_id": page[-1]["session_id"]})
        if has_more and page
        else None
    )

    display_map = _actor_display_map(conn)
    items = []
    for r in page:
        duration_s = max(0.0, (r["ended_at"] - r["started_at"]).total_seconds())
        items.append(
            {
                "session_id": r["session_id"],
                "dataset": r["dataset"],
                "actor_key": r["actor_key"],
                "actor_display_name": _actor_label(r["actor_key"], display_map),
                "started_at": _iso(r["started_at"]),
                "ended_at": _iso(r["ended_at"]),
                "duration_seconds": round(duration_s, 3),
                "events": int(r["events"]),
                "first_event_id": r["first_event_id"],
                "end_reason": r["end_reason"],
                "run_session_id": r["run_session_id"],
                "human_task_id": r["human_task_id"],
                "score": _serialize_score_summary(r),
                "incident": (
                    {
                        "id": int(r["incident_id"]),
                        "status": r["incident_status"],
                        "priority": r["incident_priority"],
                    }
                    if r["incident_id"] is not None
                    else None
                ),
            }
        )

    return {
        "items": items,
        "limit": lim,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "bundle_sha256": bundle_sha,
    }

def _load_session_score(conn: Connection, session_id: str, bundle_sha: str | None) -> dict[str, Any] | None:
    sc = schema.session_scores
    q = select(sc).where(sc.c.session_id == session_id)
    if bundle_sha:
        q = q.where(sc.c.bundle_sha256 == bundle_sha)
    else:
        q = q.order_by(sc.c.scored_at.desc()).limit(1)
    r = conn.execute(q).mappings().first()
    if r is None:
        return None
    return {
        "id": int(r["id"]),
        "bundle_sha256": r["bundle_sha256"],
        "dataset": r["dataset"],
        "event_count": int(r["event_count"]),
        "filtered_event_count": int(r["filtered_event_count"]),
        "skipped_empty": bool(r["skipped_empty"]),
        "events_fingerprint": r["events_fingerprint"],
        "scored_at": _iso(r["scored_at"]),
        "lstm_mean": r["lstm_mean"],
        "lstm_max": r["lstm_max"],
        "lstm_thr_01": r["lstm_thr_01"],
        "lstm_thr_005": r["lstm_thr_005"],
        "lstm_alert_01": bool(r["lstm_alert_01"]),
        "lstm_alert_005": bool(r["lstm_alert_005"]),
        "markov_mean": r["markov_mean"],
        "markov_max": r["markov_max"],
        "markov_thr_01": r["markov_thr_01"],
        "markov_thr_005": r["markov_thr_005"],
        "markov_alert_01": bool(r["markov_alert_01"]),
        "markov_alert_005": bool(r["markov_alert_005"]),
        "r1_count": int(r["r1_count"] or 0),
        "r2_count": int(r["r2_count"] or 0),
        "r3_count": int(r["r3_count"] or 0),
        "r1_alert": bool(r["r1_alert"]),
        "r2_alert": bool(r["r2_alert"]),
        "r3_alert": bool(r["r3_alert"]),
        "priority": r["priority"],
        "priority_reason": r["priority_reason"],
        "priority_explanation": priority_explanation(r["priority_reason"]),
        "threshold_tier": r["threshold_tier"],
        "signature_hash": r["signature_hash"],
        "signature_summary": r["signature_summary"],
        "windows": r["windows_json"],
        "rules_detail": r["rules_detail_json"],
    }

def get_session(
    conn: Connection,
    *,
    session_id: str,
    worker_name: str,
    events_limit: int = DEFAULT_SESSION_EVENTS_LIMIT,
) -> dict[str, Any] | None:
    s = schema.sessions
    srow = conn.execute(select(s).where(s.c.session_id == session_id)).mappings().first()
    if srow is None:
        return None

    bundle_sha = _active_bundle_sha(conn, worker_name)
    score = _load_session_score(conn, session_id, bundle_sha)

    inc = schema.incidents
    inc_q = select(inc).where(inc.c.session_id == session_id)
    if bundle_sha:
        inc_q = inc_q.where(inc.c.bundle_sha256 == bundle_sha)
    else:
        inc_q = inc_q.order_by(inc.c.created_at.desc()).limit(1)
    irow = conn.execute(inc_q).mappings().first()

    human_task = None
    if srow["human_task_id"]:
        ht = schema.human_tasks
        hrow = conn.execute(select(ht).where(ht.c.task_id == srow["human_task_id"])).mappings().first()
        if hrow is not None:
            human_task = {
                "task_id": hrow["task_id"],
                "card_id": hrow["card_id"],
                "planned": bool(hrow["planned"]),
                "week": hrow["week"],
                "window_start": _iso(hrow["window_start"]),
                "window_end": _iso(hrow["window_end"]),
                "window_complete": hrow["window_complete"],
                "outcome": hrow["outcome"],
            }

    ev_lim = max(1, min(int(events_limit), MAX_SESSION_EVENTS_LIMIT))
    e = schema.events
    ev_rows = conn.execute(
        select(
            e.c.dataset,
            e.c.event_id,
            e.c.event_time,
            e.c.event_source,
            e.c.event_name,
            e.c.event_name_base,
            e.c.aws_region,
            e.c.event_category,
            e.c.event_type,
            e.c.read_only,
            e.c.management_event,
            e.c.identity_type,
            e.c.identity_arn,
            e.c.role_name,
            e.c.role_session_name,
            e.c.invoked_by,
            e.c.source_ip,
            e.c.user_agent,
            e.c.error_code,
            e.c.error_class,
            e.c.actor_class,
            e.c.phase,
            e.c.is_training,
            e.c.session_id,
            e.c.seq,
        )
        .where(e.c.dataset == srow["dataset"], e.c.session_id == session_id)
        .order_by(func.coalesce(e.c.seq, 0).asc(), e.c.event_id.asc())
        .limit(ev_lim + 1)
    ).mappings().all()
    events_truncated = len(ev_rows) > ev_lim
    ev_page = ev_rows[:ev_lim]

    filtered_ids: set[str] = set()
    if score and isinstance(score.get("windows"), dict):
        fids = score["windows"].get("filtered_event_ids")
        if isinstance(fids, list):
            filtered_ids = {str(x) for x in fids}

    timeline = []
    for er in ev_page:
        item = _serialize_event_row(er)
        item["in_filtered_sequence"] = er["event_id"] in filtered_ids
        timeline.append(item)

    display_map = _actor_display_map(conn)
    duration_s = max(0.0, (srow["ended_at"] - srow["started_at"]).total_seconds())
    return {
        "session_id": srow["session_id"],
        "dataset": srow["dataset"],
        "actor_key": srow["actor_key"],
        "actor_display_name": _actor_label(srow["actor_key"], display_map),
        "started_at": _iso(srow["started_at"]),
        "ended_at": _iso(srow["ended_at"]),
        "duration_seconds": round(duration_s, 3),
        "events_count": int(srow["events"]),
        "first_event_id": srow["first_event_id"],
        "end_reason": srow["end_reason"],
        "run_session_id": srow["run_session_id"],
        "human_task_id": srow["human_task_id"],
        "algorithm_version": int(srow["algorithm_version"]),
        "human_task": human_task,
        "score": score,
        "incident": (
            {
                "id": int(irow["id"]),
                "priority": irow["priority"],
                "priority_reason": irow["priority_reason"],
                "priority_explanation": priority_explanation(irow["priority_reason"]),
                "threshold_tier": irow["threshold_tier"],
                "status": irow["status"],
                "suppressed_by_rule_id": irow["suppressed_by_rule_id"],
                "analyst_note": irow["analyst_note"],
                "created_at": _iso(irow["created_at"]),
                "updated_at": _iso(irow["updated_at"]),
                "resolved_at": _iso(irow["resolved_at"]),
            }
            if irow is not None
            else None
        ),
        "events": timeline,
        "events_truncated": events_truncated,
    }

def _incidents_summary(conn: Connection, *, dataset: str, bundle_sha: str | None) -> dict[str, Any]:
    inc = schema.incidents
    conds = []
    if dataset and dataset != "all":
        conds.append(inc.c.dataset == dataset)
    if bundle_sha:
        conds.append(inc.c.bundle_sha256 == bundle_sha)

    rows = conn.execute(
        select(inc.c.priority, inc.c.status, func.count().label("n"))
        .where(*conds)
        .group_by(inc.c.priority, inc.c.status)
    ).mappings().all()

    by_priority = {p: 0 for p in schema.PRIORITIES}
    by_status = {st: 0 for st in schema.INCIDENT_STATUSES}
    active_by_priority = {p: 0 for p in schema.PRIORITIES}
    total = 0
    for r in rows:
        n = int(r["n"])
        total += n
        by_priority[r["priority"]] = by_priority.get(r["priority"], 0) + n
        by_status[r["status"]] = by_status.get(r["status"], 0) + n
        if r["status"] in ("open", "acknowledged"):
            active_by_priority[r["priority"]] = active_by_priority.get(r["priority"], 0) + n

    return {
        "total": total,
        "by_priority": by_priority,
        "by_status": by_status,
        "active_by_priority": active_by_priority,
    }

def _serialize_incident_list_row(r: Any) -> dict[str, Any]:
    return {
        "id": int(r["id"]),
        "session_id": r["session_id"],
        "bundle_sha256": r["bundle_sha256"],
        "dataset": r["dataset"],
        "actor_key": r["actor_key"],
        "session_started_at": _iso(r["session_started_at"]),
        "priority": r["priority"],
        "priority_reason": r["priority_reason"],
        "priority_explanation": priority_explanation(r["priority_reason"]),
        "threshold_tier": r["threshold_tier"],
        "signature_hash": r["signature_hash"],
        "signature_summary": r["signature_summary"],
        "status": r["status"],
        "suppressed_by_rule_id": r["suppressed_by_rule_id"],
        "analyst_note": r["analyst_note"],
        "created_at": _iso(r["created_at"]),
        "updated_at": _iso(r["updated_at"]),
        "resolved_at": _iso(r["resolved_at"]),
        "resolved_by_username": r["resolved_by_username"],
        "scores": {
            "lstm_mean": r["lstm_mean"],
            "lstm_thr_01": r["lstm_thr_01"],
            "lstm_thr_005": r["lstm_thr_005"],
            "lstm_alert_01": bool(r["lstm_alert_01"]) if r["lstm_alert_01"] is not None else False,
            "lstm_alert_005": bool(r["lstm_alert_005"]) if r["lstm_alert_005"] is not None else False,
            "markov_mean": r["markov_mean"],
            "markov_thr_01": r["markov_thr_01"],
            "markov_thr_005": r["markov_thr_005"],
            "markov_alert_01": bool(r["markov_alert_01"]) if r["markov_alert_01"] is not None else False,
            "markov_alert_005": bool(r["markov_alert_005"]) if r["markov_alert_005"] is not None else False,
            "r1_count": int(r["r1_count"] or 0),
            "r2_count": int(r["r2_count"] or 0),
            "r3_count": int(r["r3_count"] or 0),
            "event_count": int(r["event_count"] or 0),
            "filtered_event_count": int(r["filtered_event_count"] or 0),
        },
        "group_count": 1,
        "group_incident_ids": [int(r["id"])],
        "group_first_at": _iso(r["session_started_at"]),
        "group_last_at": _iso(r["session_started_at"]),
        "group_statuses": {r["status"]: 1},
    }

def _group_incidents_24h(rows: list[Any]) -> list[dict[str, Any]]:
    groups: list[dict[str, Any]] = []
    active_by_sig: dict[str, dict[str, Any]] = {}

    for r in rows:
        sig = r["signature_hash"]
        started = r["session_started_at"]
        cur = active_by_sig.get(sig)
        if cur is not None and (cur["_latest_dt"] - started) <= GROUPING_WINDOW:
            cur["group_count"] += 1
            cur["group_incident_ids"].append(int(r["id"]))
            cur["group_first_at"] = _iso(started)
            cur["group_statuses"][r["status"]] = cur["group_statuses"].get(r["status"], 0) + 1
            if PRIORITY_RANK.get(r["priority"], 0) > PRIORITY_RANK.get(cur["priority"], 0):
                cur["priority"] = r["priority"]
                cur["priority_reason"] = r["priority_reason"]
                cur["priority_explanation"] = priority_explanation(r["priority_reason"])
        else:
            item = _serialize_incident_list_row(r)
            item["_latest_dt"] = started
            groups.append(item)
            active_by_sig[sig] = item

    for g in groups:
        g.pop("_latest_dt", None)
    return groups

def list_incidents(
    conn: Connection,
    *,
    worker_name: str,
    dataset: str = schema.DATASET_OWN,
    mode: str = "all",
    priorities: list[str] | None = None,
    statuses: list[str] | None = None,
    actor: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    grouped: bool = False,
    limit: int = DEFAULT_LIST_LIMIT,
    offset: int = 0,
) -> dict[str, Any]:
    inc = schema.incidents
    sc = schema.session_scores
    u = schema.app_users
    lim = max(1, min(int(limit), MAX_LIST_LIMIT))
    off = max(0, int(offset))
    bundle_sha = _active_bundle_sha(conn, worker_name)

    conds = []
    if dataset and dataset != "all":
        conds.append(inc.c.dataset == dataset)
    if bundle_sha:
        conds.append(inc.c.bundle_sha256 == bundle_sha)

    if mode == "strict":
        conds.append(inc.c.priority == "high")
    elif mode == "sensitive":
        conds.append(inc.c.priority.in_(("high", "medium")))

    if priorities:
        conds.append(inc.c.priority.in_(priorities))
    if statuses:
        conds.append(inc.c.status.in_(statuses))
    if actor and actor.strip():
        conds.append(inc.c.actor_key.ilike(f"%{_escape_like(actor.strip())}%", escape="\\"))
    if from_time is not None:
        conds.append(inc.c.session_started_at >= from_time)
    if to_time is not None:
        conds.append(inc.c.session_started_at <= to_time)

    base_stmt = (
        select(
            inc.c.id,
            inc.c.session_id,
            inc.c.bundle_sha256,
            inc.c.dataset,
            inc.c.actor_key,
            inc.c.session_started_at,
            inc.c.priority,
            inc.c.priority_reason,
            inc.c.threshold_tier,
            inc.c.signature_hash,
            inc.c.signature_summary,
            inc.c.status,
            inc.c.suppressed_by_rule_id,
            inc.c.analyst_note,
            inc.c.created_at,
            inc.c.updated_at,
            inc.c.resolved_at,
            u.c.username.label("resolved_by_username"),
            sc.c.lstm_mean,
            sc.c.lstm_thr_01,
            sc.c.lstm_thr_005,
            sc.c.lstm_alert_01,
            sc.c.lstm_alert_005,
            sc.c.markov_mean,
            sc.c.markov_thr_01,
            sc.c.markov_thr_005,
            sc.c.markov_alert_01,
            sc.c.markov_alert_005,
            sc.c.r1_count,
            sc.c.r2_count,
            sc.c.r3_count,
            sc.c.event_count,
            sc.c.filtered_event_count,
        )
        .select_from(
            inc.outerjoin(
                sc,
                and_(sc.c.session_id == inc.c.session_id, sc.c.bundle_sha256 == inc.c.bundle_sha256),
            ).outerjoin(u, inc.c.resolved_by == u.c.id)
        )
        .where(*conds)
        .order_by(inc.c.session_started_at.desc(), inc.c.id.desc())
    )

    if grouped:
        all_rows = conn.execute(base_stmt).mappings().all()
        all_groups = _group_incidents_24h(list(all_rows))
        total_items = len(all_groups)
        page = all_groups[off : off + lim]
        has_more = (off + lim) < total_items
        total_incidents = len(all_rows)
    else:
        total_incidents = int(
            conn.execute(select(func.count()).select_from(inc).where(*conds)).scalar_one()
        )
        rows = conn.execute(base_stmt.offset(off).limit(lim + 1)).mappings().all()
        has_more = len(rows) > lim
        page = [_serialize_incident_list_row(r) for r in rows[:lim]]
        total_items = total_incidents

    display_map = _actor_display_map(conn)
    for item in page:
        item["actor_display_name"] = _actor_label(item["actor_key"], display_map)

    return {
        "items": page,
        "grouped": grouped,
        "mode": mode,
        "limit": lim,
        "offset": off,
        "has_more": has_more,
        "total_items": total_items,
        "total_incidents": total_incidents,
        "bundle_sha256": bundle_sha,
        "summary": _incidents_summary(conn, dataset=dataset, bundle_sha=bundle_sha),
    }

def get_incident(conn: Connection, *, incident_id: int) -> dict[str, Any] | None:
    inc = schema.incidents
    u = schema.app_users
    row = conn.execute(
        select(inc, u.c.username.label("resolved_by_username"))
        .select_from(inc.outerjoin(u, inc.c.resolved_by == u.c.id))
        .where(inc.c.id == incident_id)
    ).mappings().first()
    if row is None:
        return None

    s = schema.sessions
    srow = conn.execute(select(s).where(s.c.session_id == row["session_id"])).mappings().first()
    score = _load_session_score(conn, row["session_id"], row["bundle_sha256"])

    suppression_rule = None
    if row["suppressed_by_rule_id"] is not None:
        sr = schema.suppression_rules
        srule = conn.execute(select(sr).where(sr.c.id == row["suppressed_by_rule_id"])).mappings().first()
        if srule is not None:
            suppression_rule = {
                "id": int(srule["id"]),
                "actor_pattern": srule["actor_pattern"],
                "token_signature": srule["token_signature"],
                "reason": srule["reason"],
                "expires_at": _iso(srule["expires_at"]),
                "is_active": bool(srule["is_active"]),
            }

    t0 = row["session_started_at"] - GROUPING_WINDOW
    t1 = row["session_started_at"] + GROUPING_WINDOW
    rel_rows = conn.execute(
        select(inc.c.id, inc.c.session_id, inc.c.session_started_at, inc.c.priority, inc.c.status)
        .where(
            inc.c.signature_hash == row["signature_hash"],
            inc.c.bundle_sha256 == row["bundle_sha256"],
            inc.c.id != incident_id,
            inc.c.session_started_at >= t0,
            inc.c.session_started_at <= t1,
        )
        .order_by(inc.c.session_started_at.desc(), inc.c.id.desc())
        .limit(50)
    ).mappings().all()

    display_map = _actor_display_map(conn)
    return {
        "id": int(row["id"]),
        "session_id": row["session_id"],
        "bundle_sha256": row["bundle_sha256"],
        "dataset": row["dataset"],
        "actor_key": row["actor_key"],
        "actor_display_name": _actor_label(row["actor_key"], display_map),
        "session_started_at": _iso(row["session_started_at"]),
        "priority": row["priority"],
        "priority_reason": row["priority_reason"],
        "priority_explanation": priority_explanation(row["priority_reason"]),
        "threshold_tier": row["threshold_tier"],
        "signature_hash": row["signature_hash"],
        "signature_summary": row["signature_summary"],
        "status": row["status"],
        "suppressed_by_rule_id": row["suppressed_by_rule_id"],
        "suppression_rule": suppression_rule,
        "analyst_note": row["analyst_note"],
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
        "resolved_at": _iso(row["resolved_at"]),
        "resolved_by_username": row["resolved_by_username"],
        "session": (
            {
                "session_id": srow["session_id"],
                "started_at": _iso(srow["started_at"]),
                "ended_at": _iso(srow["ended_at"]),
                "events": int(srow["events"]),
                "end_reason": srow["end_reason"],
                "run_session_id": srow["run_session_id"],
                "human_task_id": srow["human_task_id"],
            }
            if srow is not None
            else None
        ),
        "score": score,
        "related_incidents": [
            {
                "id": int(r["id"]),
                "session_id": r["session_id"],
                "session_started_at": _iso(r["session_started_at"]),
                "priority": r["priority"],
                "status": r["status"],
            }
            for r in rel_rows
        ],
    }

def patch_incident(
    conn: Connection,
    *,
    incident_id: int,
    user_id: int,
    status: str | None = None,
    analyst_note: str | None = None,
    note_provided: bool = False,
) -> dict[str, Any] | None:
    inc = schema.incidents
    existing = conn.execute(select(inc.c.id, inc.c.status).where(inc.c.id == incident_id)).mappings().first()
    if existing is None:
        return None

    now = _utcnow()
    values: dict[str, Any] = {"updated_at": now}
    if status is not None:
        values["status"] = status
        if status in ("resolved", "false_positive"):
            values["resolved_at"] = now
            values["resolved_by"] = user_id
        else:
            values["resolved_at"] = None
            values["resolved_by"] = None
            if existing["status"] == "suppressed":
                values["suppressed_by_rule_id"] = None
    if note_provided:
        values["analyst_note"] = analyst_note

    conn.execute(update(inc).where(inc.c.id == incident_id).values(**values))
    return get_incident(conn, incident_id=incident_id)

def _serialize_suppression(r: Any, now: datetime) -> dict[str, Any]:
    is_active = bool(r["is_active"])
    expires_at = r["expires_at"]
    return {
        "id": int(r["id"]),
        "actor_pattern": r["actor_pattern"],
        "token_signature": r["token_signature"],
        "reason": r["reason"],
        "expires_at": _iso(expires_at),
        "is_active": is_active,
        "is_effective": bool(is_active and expires_at > now),
        "created_by": r["created_by"],
        "created_by_username": r["created_by_username"],
        "created_at": _iso(r["created_at"]),
        "deactivated_at": _iso(r["deactivated_at"]),
        "deactivated_by": r["deactivated_by"],
        "deactivated_by_username": r["deactivated_by_username"],
        "hit_count": int(r["hit_count"] or 0),
        "last_hit_at": _iso(r["last_hit_at"]),
    }

def list_suppressions(conn: Connection, *, active_only: bool = False) -> dict[str, Any]:
    now = _utcnow()
    sr = schema.suppression_rules
    u_created = schema.app_users.alias("u_created")
    u_deact = schema.app_users.alias("u_deact")

    conds = []
    if active_only:
        conds.append(and_(sr.c.is_active.is_(True), sr.c.expires_at > now))

    rows = conn.execute(
        select(
            sr,
            u_created.c.username.label("created_by_username"),
            u_deact.c.username.label("deactivated_by_username"),
        )
        .select_from(
            sr.outerjoin(u_created, sr.c.created_by == u_created.c.id).outerjoin(
                u_deact, sr.c.deactivated_by == u_deact.c.id
            )
        )
        .where(*conds)
        .order_by(sr.c.is_active.desc(), desc(sr.c.created_at), sr.c.id.desc())
    ).mappings().all()

    return {
        "items": [_serialize_suppression(r, now) for r in rows],
        "total": len(rows),
    }

def _get_suppression(conn: Connection, rule_id: int, now: datetime) -> dict[str, Any] | None:
    sr = schema.suppression_rules
    u_created = schema.app_users.alias("u_created")
    u_deact = schema.app_users.alias("u_deact")
    row = conn.execute(
        select(
            sr,
            u_created.c.username.label("created_by_username"),
            u_deact.c.username.label("deactivated_by_username"),
        )
        .select_from(
            sr.outerjoin(u_created, sr.c.created_by == u_created.c.id).outerjoin(
                u_deact, sr.c.deactivated_by == u_deact.c.id
            )
        )
        .where(sr.c.id == rule_id)
    ).mappings().first()
    return _serialize_suppression(row, now) if row is not None else None

def create_suppression(
    conn: Connection,
    *,
    actor_pattern: str,
    token_signature: str,
    reason: str,
    expires_at: datetime,
    user_id: int,
    apply_to_open: bool = False,
) -> tuple[dict[str, Any], int]:
    now = _utcnow()
    sr = schema.suppression_rules
    rule_id = int(
        conn.execute(
            insert(sr)
            .values(
                actor_pattern=actor_pattern,
                token_signature=token_signature,
                reason=reason,
                expires_at=expires_at,
                is_active=True,
                created_by=user_id,
                created_at=now,
                hit_count=0,
            )
            .returning(sr.c.id)
        ).scalar_one()
    )

    suppressed_count = 0
    if apply_to_open:
        inc = schema.incidents
        open_rows = conn.execute(
            select(inc.c.id, inc.c.actor_key, inc.c.signature_summary)
            .where(inc.c.status == "open")
        ).mappings().all()
        matched_ids = [
            int(r["id"])
            for r in open_rows
            if r["signature_summary"]
            and detector.wildcard_match(r["actor_key"], actor_pattern)
            and detector.wildcard_match(r["signature_summary"], token_signature)
        ]
        if matched_ids:
            conn.execute(
                update(inc)
                .where(inc.c.id.in_(matched_ids))
                .values(status="suppressed", suppressed_by_rule_id=rule_id, updated_at=now)
            )
            conn.execute(
                update(sr)
                .where(sr.c.id == rule_id)
                .values(hit_count=len(matched_ids), last_hit_at=now)
            )
            suppressed_count = len(matched_ids)

    item = _get_suppression(conn, rule_id, now)
    assert item is not None
    return item, suppressed_count

def deactivate_suppression(conn: Connection, *, rule_id: int, user_id: int) -> dict[str, Any] | None:
    now = _utcnow()
    sr = schema.suppression_rules
    existing = conn.execute(select(sr.c.id, sr.c.is_active).where(sr.c.id == rule_id)).mappings().first()
    if existing is None:
        return None
    if existing["is_active"]:
        conn.execute(
            update(sr)
            .where(sr.c.id == rule_id)
            .values(is_active=False, deactivated_at=now, deactivated_by=user_id)
        )
    return _get_suppression(conn, rule_id, now)
