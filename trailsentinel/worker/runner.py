from __future__ import annotations

import argparse
import json
import signal
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import OperationalError

from .. import DATA_DIR, REPO
from ..features import slices
from ..labels import actors
from ..models import lstm_ae
from ..notifications import (
    IncidentNotificationEvent,
    dispatch_incident_notifications,
)
from ..notifications.dispatch import is_priority_escalation
from ..store import db, schema
from . import replay as replay_mod
from .bundle import BundleError, BundleSpec, DEFAULT_BUNDLE_SPEC, LoadedBundle, load_bundle
from .detector import (
    ActorTuning,
    DetectorError,
    SuppressionRule,
    canonical_principal,
    default_principal_label,
    evaluate_session,
    events_fingerprint,
    match_suppression_rule,
    resolve_incident_decision,
)

__all__ = [
    "DEFAULT_WORKER_NAME",
    "DEFAULT_BATCH_SIZE",
    "DEFAULT_INTERVAL_S",
    "DEFAULT_REPLAY_INTERVAL_S",
    "CycleResult",
    "post_cut_summary",
    "run_once",
    "run_replay_only_tick",
    "run_loop",
    "main",
]

DEFAULT_WORKER_NAME = "default"
DEFAULT_BATCH_SIZE = 100
DEFAULT_INTERVAL_S = 15.0
DEFAULT_REPLAY_INTERVAL_S = 1.0
LOCK_PREFIX = "trailsentinel-worker:"

@dataclass
class CycleResult:
    status: str
    ready: bool
    worker_name: str
    dataset: str
    bundle_sha256: str | None = None
    slice_name: str | None = None
    validation_error: str | None = None
    candidates_checked: int = 0
    sessions_scored: int = 0
    sessions_skipped_unchanged: int = 0
    sessions_skipped_empty: int = 0
    incidents_created: int = 0
    incidents_updated: int = 0
    incidents_suppressed: int = 0
    total_scored_sessions: int = 0
    total_incidents: int = 0
    total_suppressed: int = 0
    checkpoint_at: str | None = None
    checkpoint_session_id: str | None = None
    duration_s: float = 0.0
    post_cut: dict[str, Any] | None = None
    replay_runs_touched: int = 0
    replay_items_processed: int = 0
    notifications_sent: int = 0
    notifications_failed: int = 0
    notifications_skipped: int = 0

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def _read_db_meta(conn: Connection) -> dict[str, Any]:
    rows = conn.execute(select(schema.meta.c.key, schema.meta.c.value)).all()
    return {row.key: row.value for row in rows}

def _upsert_worker_not_ready(
    conn: Connection,
    *,
    worker_name: str,
    spec: BundleSpec,
    error_message: str,
    started_at: datetime,
    now: datetime,
) -> None:
    t = schema.worker_state
    stmt = pg_insert(t).values(
        worker_name=worker_name,
        ready=False,
        bundle_sha256=None,
        slice_name=spec.slice_name,
        slice_sha256=None,
        ip_ranges_sha256=None,
        models_json=None,
        validation_error=error_message,
        started_at=started_at,
        last_heartbeat=now,
        updated_at=now,
    ).on_conflict_do_update(
        index_elements=[t.c.worker_name],
        set_={
            "ready": False,
            "bundle_sha256": None,
            "slice_name": spec.slice_name,
            "slice_sha256": None,
            "ip_ranges_sha256": None,
            "models_json": None,
            "validation_error": error_message,
            "last_heartbeat": now,
            "updated_at": now,
        },
    )
    conn.execute(stmt)

def _upsert_worker_ready(
    conn: Connection,
    *,
    worker_name: str,
    bundle: LoadedBundle,
    started_at: datetime,
    now: datetime,
) -> None:
    t = schema.worker_state
    stmt = pg_insert(t).values(
        worker_name=worker_name,
        ready=True,
        bundle_sha256=bundle.bundle_sha256,
        slice_name=bundle.slice_name,
        slice_sha256=bundle.slice_sha256,
        ip_ranges_sha256=bundle.ip_ranges_sha256,
        models_json=bundle.models_json,
        validation_error=None,
        started_at=started_at,
        last_heartbeat=now,
        updated_at=now,
    ).on_conflict_do_update(
        index_elements=[t.c.worker_name],
        set_={
            "ready": True,
            "bundle_sha256": bundle.bundle_sha256,
            "slice_name": bundle.slice_name,
            "slice_sha256": bundle.slice_sha256,
            "ip_ranges_sha256": bundle.ip_ranges_sha256,
            "models_json": bundle.models_json,
            "validation_error": None,
            "started_at": started_at,
            "last_heartbeat": now,
            "updated_at": now,
        },
    )
    conn.execute(stmt)

def _aggregate_counts(conn: Connection, dataset: str, bundle_sha256: str) -> tuple[int, int, int]:
    sc = schema.session_scores
    inc = schema.incidents
    total_scored = conn.execute(
        select(func.count()).select_from(sc).where(
            sc.c.dataset == dataset, sc.c.bundle_sha256 == bundle_sha256
        )
    ).scalar_one()
    total_incidents = conn.execute(
        select(func.count()).select_from(inc).where(
            inc.c.dataset == dataset, inc.c.bundle_sha256 == bundle_sha256
        )
    ).scalar_one()
    total_suppressed = conn.execute(
        select(func.count()).select_from(inc).where(
            inc.c.dataset == dataset,
            inc.c.bundle_sha256 == bundle_sha256,
            inc.c.status == "suppressed",
        )
    ).scalar_one()
    return int(total_scored), int(total_incidents), int(total_suppressed)

def _update_checkpoint(
    conn: Connection,
    *,
    worker_name: str,
    dataset: str,
    bundle_sha256: str,
    checkpoint_at: datetime | None,
    checkpoint_session_id: str | None,
    now: datetime,
) -> tuple[int, int, int, datetime | None, str | None]:
    total_scored, total_incidents, total_suppressed = _aggregate_counts(conn, dataset, bundle_sha256)
    t = schema.worker_state
    values: dict[str, Any] = {
        "last_heartbeat": now,
        "last_run_at": now,
        "scored_sessions": total_scored,
        "incidents_created": total_incidents,
        "incidents_suppressed": total_suppressed,
        "updated_at": now,
    }
    if checkpoint_at is not None and checkpoint_session_id is not None:
        values["checkpoint_at"] = checkpoint_at
        values["checkpoint_session_id"] = checkpoint_session_id

    conn.execute(update(t).where(t.c.worker_name == worker_name).values(**values))
    row = conn.execute(
        select(t.c.checkpoint_at, t.c.checkpoint_session_id).where(t.c.worker_name == worker_name)
    ).one()
    return total_scored, total_incidents, total_suppressed, row.checkpoint_at, row.checkpoint_session_id

def _load_active_suppressions(conn: Connection, now: datetime) -> list[SuppressionRule]:
    sr = schema.suppression_rules
    rows = conn.execute(
        select(sr.c.id, sr.c.actor_pattern, sr.c.token_signature, sr.c.reason, sr.c.expires_at, sr.c.is_active)
        .where(sr.c.is_active.is_(True), sr.c.expires_at > now)
        .order_by(sr.c.id.asc())
    ).all()
    return [
        SuppressionRule(
            id=int(r.id),
            actor_pattern=r.actor_pattern,
            token_signature=r.token_signature,
            reason=r.reason,
            expires_at=r.expires_at,
            is_active=bool(r.is_active),
        )
        for r in rows
    ]

def _load_actor_tunings(conn: Connection) -> dict[str, ActorTuning]:
    ap = schema.actor_profiles
    rows = conn.execute(
        select(
            ap.c.principal_key,
            ap.c.sensitivity_mode,
            ap.c.lstm_thr_override,
            ap.c.markov_thr_override,
            ap.c.tuning_reason,
            ap.c.maintenance_until,
            ap.c.maintenance_reason,
        )
    ).all()
    return {
        str(r.principal_key): ActorTuning(
            principal_key=str(r.principal_key),
            sensitivity_mode=str(r.sensitivity_mode),
            lstm_thr_override=float(r.lstm_thr_override) if r.lstm_thr_override is not None else None,
            markov_thr_override=float(r.markov_thr_override) if r.markov_thr_override is not None else None,
            tuning_reason=r.tuning_reason,
            maintenance_until=r.maintenance_until,
            maintenance_reason=r.maintenance_reason,
        )
        for r in rows
    }

def _select_candidates(conn: Connection, dataset: str, bundle_sha256: str) -> list[dict[str, Any]]:
    s = schema.sessions
    sc = schema.session_scores
    q = (
        select(
            s.c.session_id,
            s.c.actor_key,
            s.c.started_at,
            s.c.ended_at,
            s.c.events,
            s.c.end_reason,
            s.c.human_task_id,
            sc.c.events_fingerprint.label("existing_fingerprint"),
        )
        .select_from(
            s.outerjoin(
                sc,
                and_(sc.c.session_id == s.c.session_id, sc.c.bundle_sha256 == bundle_sha256),
            )
        )
        .where(
            s.c.dataset == dataset,
            or_(
                sc.c.id.is_(None),
                s.c.end_reason == "open",
                s.c.events != sc.c.event_count,
                s.c.human_task_id.is_not(None),
            ),
        )
        .order_by(s.c.ended_at.asc(), s.c.session_id.asc())
    )
    return [dict(row) for row in conn.execute(q).mappings().all()]

def _load_batch_events(
    conn: Connection, dataset: str, session_ids: list[str]
) -> dict[str, list[tuple[int, str, str, dict[str, Any]]]]:
    e = schema.events
    rows = conn.execute(
        select(e.c.session_id, e.c.seq, e.c.event_id, e.c.raw_sha256, e.c.raw)
        .where(e.c.dataset == dataset, e.c.session_id.in_(session_ids))
        .order_by(e.c.session_id.asc(), e.c.seq.asc(), e.c.event_id.asc())
    ).all()
    by_session: dict[str, list[tuple[int, str, str, dict[str, Any]]]] = defaultdict(list)
    for r in rows:
        seq = 0 if r.seq is None else int(r.seq)
        by_session[r.session_id].append((seq, r.event_id, r.raw_sha256, r.raw))
    return by_session

def _load_human_windows(conn: Connection, task_ids: list[str]) -> dict[str, actors.HumanWindow]:
    if not task_ids:
        return {}
    ht = schema.human_tasks
    rows = conn.execute(
        select(ht.c.task_id, ht.c.window_start, ht.c.window_end, ht.c.window_complete)
        .where(
            ht.c.task_id.in_(task_ids),
            ht.c.window_start.is_not(None),
            ht.c.window_end.is_not(None),
        )
    ).all()
    return {
        r.task_id: actors.HumanWindow(r.window_start, r.window_end, bool(r.window_complete))
        for r in rows
    }

def _load_existing_incidents(
    conn: Connection, session_ids: list[str], bundle_sha256: str
) -> dict[str, dict[str, Any]]:
    inc = schema.incidents
    rows = conn.execute(
        select(
            inc.c.id,
            inc.c.session_id,
            inc.c.priority,
            inc.c.status,
            inc.c.suppressed_by_rule_id,
            inc.c.analyst_note,
        ).where(inc.c.session_id.in_(session_ids), inc.c.bundle_sha256 == bundle_sha256)
    ).mappings().all()
    return {r["session_id"]: dict(r) for r in rows}

def _upsert_session_score(conn: Connection, row_values: dict[str, Any]) -> None:
    sc = schema.session_scores
    update_cols = {k: v for k, v in row_values.items() if k not in ("session_id", "bundle_sha256")}
    stmt = pg_insert(sc).values(**row_values).on_conflict_do_update(
        index_elements=[sc.c.session_id, sc.c.bundle_sha256],
        set_=update_cols,
    )
    conn.execute(stmt)

def post_cut_summary(
    conn: Connection,
    bundle_sha256: str,
    cut_iso: str,
    dataset: str = schema.DATASET_OWN,
) -> dict[str, Any]:
    cut_dt = actors.parse_time(cut_iso)
    row = conn.execute(
        text("""
            SELECT
                count(*) AS total_sessions,
                count(*) FILTER (WHERE NOT sc.skipped_empty) AS evaluated_sessions,
                count(*) FILTER (WHERE sc.skipped_empty) AS skipped_empty,
                count(*) FILTER (WHERE sc.lstm_alert_01) AS lstm_01,
                count(*) FILTER (WHERE sc.lstm_alert_005) AS lstm_005,
                count(*) FILTER (WHERE sc.markov_alert_01) AS markov_01,
                count(*) FILTER (WHERE sc.markov_alert_005) AS markov_005,
                count(*) FILTER (WHERE sc.lstm_alert_01 AND sc.markov_alert_01) AS both_01,
                count(*) FILTER (WHERE sc.lstm_alert_005 AND sc.markov_alert_005) AS both_005,
                count(*) FILTER (WHERE sc.r1_alert) AS r1_alerts,
                count(*) FILTER (WHERE sc.r2_alert) AS r2_alerts,
                count(*) FILTER (WHERE sc.r3_alert) AS r3_alerts,
                count(*) FILTER (WHERE sc.priority = 'high') AS priority_high,
                count(*) FILTER (WHERE sc.priority = 'medium') AS priority_medium,
                count(*) FILTER (WHERE sc.priority = 'low') AS priority_low,
                count(*) FILTER (WHERE sc.priority IS NOT NULL) AS incidents_total
            FROM session_scores sc
            JOIN sessions s ON s.session_id = sc.session_id
            WHERE sc.dataset = :dataset
              AND sc.bundle_sha256 = :bundle_sha256
              AND s.started_at >= :cut_dt
        """),
        {"dataset": dataset, "bundle_sha256": bundle_sha256, "cut_dt": cut_dt},
    ).mappings().one()

    total = int(row["total_sessions"])
    evaluated = int(row["evaluated_sessions"])
    denom = evaluated if evaluated > 0 else 0

    def _rate(cnt: int) -> float | None:
        return round(cnt / denom, 6) if denom > 0 else None

    return {
        "cut": cut_iso,
        "dataset": dataset,
        "total_sessions": total,
        "evaluated_sessions": evaluated,
        "skipped_empty": int(row["skipped_empty"]),
        "lstm_01": {"alerts": int(row["lstm_01"]), "rate": _rate(int(row["lstm_01"]))},
        "lstm_005": {"alerts": int(row["lstm_005"]), "rate": _rate(int(row["lstm_005"]))},
        "markov_01": {"alerts": int(row["markov_01"]), "rate": _rate(int(row["markov_01"]))},
        "markov_005": {"alerts": int(row["markov_005"]), "rate": _rate(int(row["markov_005"]))},
        "both_01": {"alerts": int(row["both_01"]), "rate": _rate(int(row["both_01"]))},
        "both_005": {"alerts": int(row["both_005"]), "rate": _rate(int(row["both_005"]))},
        "rules": {
            "r1": int(row["r1_alerts"]),
            "r2": int(row["r2_alerts"]),
            "r3": int(row["r3_alerts"]),
        },
        "priorities": {
            "high": int(row["priority_high"]),
            "medium": int(row["priority_medium"]),
            "low": int(row["priority_low"]),
            "incidents_total": int(row["incidents_total"]),
            "high_rate": _rate(int(row["priority_high"])),
            "incidents_rate": _rate(int(row["incidents_total"])),
        },
    }

def _try_acquire_lock(conn: Connection, worker_name: str) -> bool:
    return bool(
        conn.execute(
            text("SELECT pg_try_advisory_lock(hashtext(:key))"),
            {"key": f"{LOCK_PREFIX}{worker_name}"},
        ).scalar_one()
    )

def _release_lock(conn: Connection, worker_name: str) -> None:
    conn.execute(
        text("SELECT pg_advisory_unlock(hashtext(:key))"),
        {"key": f"{LOCK_PREFIX}{worker_name}"},
    )

def run_once(
    engine: Engine,
    *,
    data_dir: Path = DATA_DIR,
    repo_dir: Path = REPO,
    spec: BundleSpec = DEFAULT_BUNDLE_SPEC,
    bundle: LoadedBundle | None = None,
    dataset: str = schema.DATASET_OWN,
    worker_name: str = DEFAULT_WORKER_NAME,
    batch_size: int = DEFAULT_BATCH_SIZE,
    started_at: datetime | None = None,
) -> tuple[CycleResult, LoadedBundle | None]:
    t0 = time.monotonic()
    started = started_at or _utcnow()
    batch_size = max(1, int(batch_size))

    with engine.connect() as lock_conn:
        if not _try_acquire_lock(lock_conn, worker_name):
            return (
                CycleResult(
                    status="busy",
                    ready=False,
                    worker_name=worker_name,
                    dataset=dataset,
                    validation_error="другой экземпляр worker с тем же именем уже выполняется",
                    duration_s=round(time.monotonic() - t0, 3),
                ),
                bundle,
            )
        lock_conn.commit()
        try:
            if bundle is None:
                with engine.begin() as conn:
                    db_meta = _read_db_meta(conn)
                try:
                    bundle = load_bundle(
                        data_dir=data_dir,
                        spec=spec,
                        repo_dir=repo_dir,
                        expected_db_meta=db_meta,
                    )
                except BundleError as exc:
                    now = _utcnow()
                    with engine.begin() as conn:
                        _upsert_worker_not_ready(
                            conn,
                            worker_name=worker_name,
                            spec=spec,
                            error_message=str(exc),
                            started_at=started,
                            now=now,
                        )
                    return (
                        CycleResult(
                            status="not_ready",
                            ready=False,
                            worker_name=worker_name,
                            dataset=dataset,
                            slice_name=spec.slice_name,
                            validation_error=str(exc),
                            duration_s=round(time.monotonic() - t0, 3),
                        ),
                        None,
                    )

            now = _utcnow()
            with engine.begin() as conn:
                _upsert_worker_ready(
                    conn,
                    worker_name=worker_name,
                    bundle=bundle,
                    started_at=started,
                    now=now,
                )
                candidates = _select_candidates(conn, dataset, bundle.bundle_sha256)

            result = CycleResult(
                status="ok",
                ready=True,
                worker_name=worker_name,
                dataset=dataset,
                bundle_sha256=bundle.bundle_sha256,
                slice_name=bundle.slice_name,
                candidates_checked=len(candidates),
            )

            with lstm_ae.cpu_runtime():
                for offset in range(0, len(candidates), batch_size):
                    chunk = candidates[offset : offset + batch_size]
                    session_ids = [c["session_id"] for c in chunk]
                    task_ids = sorted({c["human_task_id"] for c in chunk if c["human_task_id"]})

                    pending_notifications: list[IncidentNotificationEvent] = []
                    with engine.begin() as conn:
                        batch_now = _utcnow()
                        events_by_sid = _load_batch_events(conn, dataset, session_ids)
                        human_windows = _load_human_windows(conn, task_ids)
                        existing_incidents = _load_existing_incidents(conn, session_ids, bundle.bundle_sha256)
                        active_rules = _load_active_suppressions(conn, batch_now)
                        actor_tunings = _load_actor_tunings(conn)
                        ap = schema.actor_profiles
                        actor_names = {
                            str(r.principal_key): str(r.display_name)
                            for r in conn.execute(
                                select(ap.c.principal_key, ap.c.display_name).where(ap.c.display_name.is_not(None))
                            ).all()
                            if r.display_name
                        }

                        last_ended_at: datetime | None = None
                        last_session_id: str | None = None

                        for cand in chunk:
                            sid = cand["session_id"]
                            ev_rows = events_by_sid.get(sid, [])
                            hwin = human_windows.get(cand["human_task_id"]) if cand["human_task_id"] else None
                            fp = events_fingerprint([(seq, eid, sha) for seq, eid, sha, _ in ev_rows], hwin)

                            if cand["existing_fingerprint"] == fp:
                                result.sessions_skipped_unchanged += 1
                                continue

                            raw_events = [raw for _, _, _, raw in ev_rows]
                            evaluation = evaluate_session(
                                bundle,
                                actor_key=cand["actor_key"],
                                raw_events=raw_events,
                                events_fp=fp,
                                human_window=hwin,
                            )

                            _upsert_session_score(
                                conn,
                                evaluation.to_score_row(sid, bundle.bundle_sha256, dataset, batch_now),
                            )
                            result.sessions_scored += 1
                            if evaluation.skipped_empty:
                                result.sessions_skipped_empty += 1

                            principal = canonical_principal(cand["actor_key"])
                            actor_label = actor_names.get(principal) or default_principal_label(principal)
                            decision = resolve_incident_decision(
                                evaluation,
                                actor_key=cand["actor_key"],
                                tuning=actor_tunings.get(principal),
                                now=batch_now,
                            )

                            if decision.create_incident:
                                assert decision.priority is not None
                                assert decision.signature_hash is not None
                                assert decision.signature_summary is not None
                                existing_inc = existing_incidents.get(sid)
                                if existing_inc is None:
                                    matched = match_suppression_rule(
                                        cand["actor_key"],
                                        decision.signature_summary,
                                        active_rules,
                                        batch_now,
                                    )
                                    if matched is not None:
                                        status = "suppressed"
                                        sup_id = matched.id
                                        auto_note = None
                                    elif decision.suppressed_by_maintenance:
                                        status = "suppressed"
                                        sup_id = None
                                        auto_note = decision.maintenance_note
                                    else:
                                        status = "open"
                                        sup_id = None
                                        auto_note = None
                                    inserted_inc_id = conn.execute(
                                        pg_insert(schema.incidents)
                                        .values(
                                            session_id=sid,
                                            bundle_sha256=bundle.bundle_sha256,
                                            dataset=dataset,
                                            actor_key=cand["actor_key"],
                                            session_started_at=cand["started_at"],
                                            priority=decision.priority,
                                            priority_reason=decision.priority_reason,
                                            threshold_tier=decision.threshold_tier,
                                            signature_hash=decision.signature_hash,
                                            signature_summary=decision.signature_summary,
                                            status=status,
                                            suppressed_by_rule_id=sup_id,
                                            analyst_note=auto_note,
                                            created_at=batch_now,
                                            updated_at=batch_now,
                                        )
                                        .returning(schema.incidents.c.id)
                                    ).scalar_one()
                                    result.incidents_created += 1
                                    pending_notifications.append(
                                        IncidentNotificationEvent(
                                            event_type="incident_created",
                                            incident_id=int(inserted_inc_id),
                                            session_id=sid,
                                            dataset=dataset,
                                            priority=decision.priority,
                                            previous_priority=None,
                                            status=status,
                                            actor_key=cand["actor_key"],
                                            actor_label=actor_label,
                                            priority_reason=decision.priority_reason,
                                            signature_summary=decision.signature_summary,
                                            session_started_at=slices.iso(cand["started_at"]),
                                            lstm_mean=evaluation.lstm_mean,
                                            markov_mean=evaluation.markov_mean,
                                        )
                                    )
                                    if matched is not None:
                                        conn.execute(
                                            update(schema.suppression_rules)
                                            .where(schema.suppression_rules.c.id == matched.id)
                                            .values(
                                                hit_count=schema.suppression_rules.c.hit_count + 1,
                                                last_hit_at=batch_now,
                                            )
                                        )
                                        result.incidents_suppressed += 1
                                    elif decision.suppressed_by_maintenance:
                                        result.incidents_suppressed += 1
                                else:
                                    inc_updates: dict[str, Any] = {
                                        "actor_key": cand["actor_key"],
                                        "session_started_at": cand["started_at"],
                                        "priority": decision.priority,
                                        "priority_reason": decision.priority_reason,
                                        "threshold_tier": decision.threshold_tier,
                                        "signature_hash": decision.signature_hash,
                                        "signature_summary": decision.signature_summary,
                                        "updated_at": batch_now,
                                    }
                                    eff_status = str(existing_inc["status"])
                                    if existing_inc["status"] == "open":
                                        matched = match_suppression_rule(
                                            cand["actor_key"],
                                            decision.signature_summary,
                                            active_rules,
                                            batch_now,
                                        )
                                        if matched is not None:
                                            inc_updates["status"] = "suppressed"
                                            inc_updates["suppressed_by_rule_id"] = matched.id
                                            eff_status = "suppressed"
                                            conn.execute(
                                                update(schema.suppression_rules)
                                                .where(schema.suppression_rules.c.id == matched.id)
                                                .values(
                                                    hit_count=schema.suppression_rules.c.hit_count + 1,
                                                    last_hit_at=batch_now,
                                                )
                                            )
                                            result.incidents_suppressed += 1
                                        elif decision.suppressed_by_maintenance:
                                            inc_updates["status"] = "suppressed"
                                            inc_updates["suppressed_by_rule_id"] = None
                                            eff_status = "suppressed"
                                            if not existing_inc.get("analyst_note"):
                                                inc_updates["analyst_note"] = decision.maintenance_note
                                            result.incidents_suppressed += 1
                                    conn.execute(
                                        update(schema.incidents)
                                        .where(schema.incidents.c.id == existing_inc["id"])
                                        .values(**inc_updates)
                                    )
                                    result.incidents_updated += 1
                                    if is_priority_escalation(existing_inc.get("priority"), decision.priority):
                                        pending_notifications.append(
                                            IncidentNotificationEvent(
                                                event_type="incident_escalated",
                                                incident_id=int(existing_inc["id"]),
                                                session_id=sid,
                                                dataset=dataset,
                                                priority=decision.priority,
                                                previous_priority=str(existing_inc.get("priority")),
                                                status=eff_status,
                                                actor_key=cand["actor_key"],
                                                actor_label=actor_label,
                                                priority_reason=decision.priority_reason,
                                                signature_summary=decision.signature_summary,
                                                session_started_at=slices.iso(cand["started_at"]),
                                                lstm_mean=evaluation.lstm_mean,
                                                markov_mean=evaluation.markov_mean,
                                            )
                                        )

                            last_ended_at = cand["ended_at"]
                            last_session_id = sid

                        _update_checkpoint(
                            conn,
                            worker_name=worker_name,
                            dataset=dataset,
                            bundle_sha256=bundle.bundle_sha256,
                            checkpoint_at=last_ended_at,
                            checkpoint_session_id=last_session_id,
                            now=batch_now,
                        )

                    if pending_notifications:
                        try:
                            nstats = dispatch_incident_notifications(engine, pending_notifications)
                            result.notifications_sent += nstats.get("sent", 0)
                            result.notifications_failed += nstats.get("failed", 0)
                            result.notifications_skipped += nstats.get("skipped", 0)
                        except Exception:
                            result.notifications_failed += len(pending_notifications)

                replay_tick = replay_mod.process_replay_tick(engine, bundle)
                result.replay_runs_touched = replay_tick.runs_touched
                result.replay_items_processed = replay_tick.items_processed

            final_now = _utcnow()
            with engine.begin() as conn:
                tot_sc, tot_inc, tot_sup, ck_at, ck_sid = _update_checkpoint(
                    conn,
                    worker_name=worker_name,
                    dataset=dataset,
                    bundle_sha256=bundle.bundle_sha256,
                    checkpoint_at=None,
                    checkpoint_session_id=None,
                    now=final_now,
                )
                post_cut = post_cut_summary(conn, bundle.bundle_sha256, bundle.slice_cut, dataset=dataset)

            result.total_scored_sessions = tot_sc
            result.total_incidents = tot_inc
            result.total_suppressed = tot_sup
            result.checkpoint_at = slices.iso(ck_at) if ck_at is not None else None
            result.checkpoint_session_id = ck_sid
            result.post_cut = post_cut
            result.duration_s = round(time.monotonic() - t0, 3)
            return result, bundle
        except DetectorError as exc:
            now = _utcnow()
            with engine.begin() as conn:
                _upsert_worker_not_ready(
                    conn,
                    worker_name=worker_name,
                    spec=spec,
                    error_message=str(exc),
                    started_at=started,
                    now=now,
                )
            return (
                CycleResult(
                    status="error",
                    ready=False,
                    worker_name=worker_name,
                    dataset=dataset,
                    bundle_sha256=bundle.bundle_sha256 if bundle else None,
                    slice_name=spec.slice_name,
                    validation_error=str(exc),
                    duration_s=round(time.monotonic() - t0, 3),
                ),
                bundle,
            )
        finally:
            try:
                _release_lock(lock_conn, worker_name)
                lock_conn.commit()
            except OperationalError:
                pass

def run_replay_only_tick(
    engine: Engine,
    bundle: LoadedBundle,
    *,
    worker_name: str = DEFAULT_WORKER_NAME,
    max_items_per_run: int | None = None,
) -> replay_mod.ReplayTickResult:
    with engine.connect() as lock_conn:
        if not _try_acquire_lock(lock_conn, worker_name):
            return replay_mod.ReplayTickResult()
        lock_conn.commit()
        try:
            with lstm_ae.cpu_runtime():
                return replay_mod.process_replay_tick(
                    engine,
                    bundle,
                    max_items_per_run=max_items_per_run,
                )
        finally:
            try:
                _release_lock(lock_conn, worker_name)
                lock_conn.commit()
            except OperationalError:
                pass

def run_loop(
    engine: Engine,
    *,
    interval_s: float = DEFAULT_INTERVAL_S,
    replay_interval_s: float = DEFAULT_REPLAY_INTERVAL_S,
    data_dir: Path = DATA_DIR,
    repo_dir: Path = REPO,
    spec: BundleSpec = DEFAULT_BUNDLE_SPEC,
    dataset: str = schema.DATASET_OWN,
    worker_name: str = DEFAULT_WORKER_NAME,
    batch_size: int = DEFAULT_BATCH_SIZE,
    max_cycles: int | None = None,
) -> int:
    stop = False
    replay_poll = max(0.1, float(replay_interval_s))

    def _handle_stop(_signum, _frame):
        nonlocal stop
        stop = True

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGINT, _handle_stop)
        signal.signal(signal.SIGTERM, _handle_stop)
    except ValueError:
        prev_int = prev_term = None

    started_at = _utcnow()
    loaded_bundle: LoadedBundle | None = None
    cycles = 0
    try:
        while not stop:
            res, loaded_bundle = run_once(
                engine,
                data_dir=data_dir,
                repo_dir=repo_dir,
                spec=spec,
                bundle=loaded_bundle,
                dataset=dataset,
                worker_name=worker_name,
                batch_size=batch_size,
                started_at=started_at,
            )
            print(json.dumps(res.to_json(), ensure_ascii=False), flush=True)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            cycle_deadline = time.monotonic() + max(0.0, float(interval_s))
            next_replay_check = time.monotonic() + replay_poll
            while not stop:
                now_mono = time.monotonic()
                remaining = cycle_deadline - now_mono
                if remaining <= 0:
                    break
                if loaded_bundle is not None and now_mono >= next_replay_check:
                    if replay_mod.has_active_replay_runs(engine):
                        run_replay_only_tick(engine, loaded_bundle, worker_name=worker_name)
                    next_replay_check = time.monotonic() + replay_poll
                    continue
                sleep_step = min(0.25, remaining)
                if loaded_bundle is not None:
                    sleep_step = min(sleep_step, max(0.05, next_replay_check - now_mono))
                time.sleep(sleep_step)
    finally:
        if prev_int is not None:
            signal.signal(signal.SIGINT, prev_int)
        if prev_term is not None:
            signal.signal(signal.SIGTERM, prev_term)
    return 0

def main(args: argparse.Namespace) -> int:
    engine = db.make_engine()
    try:
        if args.loop:
            return run_loop(
                engine,
                interval_s=args.interval,
                data_dir=args.data_dir,
                dataset=args.dataset,
                worker_name=args.worker_name,
                batch_size=args.batch_size,
            )
        res, _ = run_once(
            engine,
            data_dir=args.data_dir,
            dataset=args.dataset,
            worker_name=args.worker_name,
            batch_size=args.batch_size,
        )
        print(json.dumps(res.to_json(), ensure_ascii=False, indent=1))
        return 0 if res.status == "ok" else 1
    except OperationalError as exc:
        print(
            json.dumps(
                {"status": "error", "ready": False, "error": f"локальный PostgreSQL недоступен: {exc}"},
                ensure_ascii=False,
                indent=1,
            )
        )
        return 1
    finally:
        engine.dispose()
