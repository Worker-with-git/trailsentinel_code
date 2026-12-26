from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from statistics import median
from typing import Any

from sqlalchemy import and_, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection

from ..features import slices
from ..store import schema
from ..worker import detector
from . import queries

__all__ = [
    "ActorProfileConflictError",
    "ActorProfileValidationError",
    "DEFAULT_ACTORS_LIMIT",
    "MAX_ACTORS_LIMIT",
    "list_actors",
    "get_actor_detail",
    "create_actor_profile",
    "upsert_actor_profile",
    "delete_actor_profile",
]

DEFAULT_ACTORS_LIMIT = 100
MAX_ACTORS_LIMIT = 500
BASELINE_SAMPLE_SESSIONS = 200
MAX_TAGS = 20
MAX_TAG_LEN = 48

class ActorProfileConflictError(ValueError):
    pass

class ActorProfileValidationError(ValueError):
    pass

def _iso(dt: datetime | None) -> str | None:
    return slices.iso(dt) if dt is not None else None

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def _normalize_tags(tags: list[str] | None) -> list[str]:
    if not tags:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in tags:
        cleaned = str(raw).strip()
        if not cleaned:
            continue
        if len(cleaned) > MAX_TAG_LEN:
            raise ActorProfileValidationError(f"длина тега не должна превышать {MAX_TAG_LEN} символов")
        low = cleaned.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append(cleaned)
        if len(out) > MAX_TAGS:
            raise ActorProfileValidationError(f"не более {MAX_TAGS} тегов на субъект")
    return out

def _validate_tuning(
    *,
    sensitivity_mode: str,
    lstm_thr_override: float | None,
    markov_thr_override: float | None,
    tuning_reason: str | None,
    maintenance_until: datetime | None,
) -> None:
    if sensitivity_mode not in schema.ACTOR_SENSITIVITY_MODES:
        raise ActorProfileValidationError(f"недопустимый режим чувствительности: {sensitivity_mode!r}")

    for name, val in (("lstm_thr_override", lstm_thr_override), ("markov_thr_override", markov_thr_override)):
        if val is not None:
            if not math.isfinite(val) or val <= 0:
                raise ActorProfileValidationError(f"порог {name} должен быть конечным положительным числом")

    if sensitivity_mode == "custom":
        if lstm_thr_override is None and markov_thr_override is None:
            raise ActorProfileValidationError(
                "для режима custom укажите хотя бы один порог (lstm_thr_override или markov_thr_override)"
            )
        if not tuning_reason or len(tuning_reason.strip()) < 3:
            raise ActorProfileValidationError(
                "для режима custom укажите причину изменения порогов (tuning_reason, минимум 3 символа)"
            )

    if maintenance_until is not None and maintenance_until.tzinfo is None:
        raise ActorProfileValidationError("maintenance_until должен содержать часовой пояс (UTC)")

def _active_bundle_info(conn: Connection, worker_name: str) -> tuple[str | None, dict[str, float | None]]:
    ws = schema.worker_state
    row = conn.execute(
        select(ws.c.bundle_sha256, ws.c.models_json).where(ws.c.worker_name == worker_name)
    ).mappings().first()
    if row is None:
        return None, {
            "lstm_thr_01": None,
            "lstm_thr_005": None,
            "markov_thr_01": None,
            "markov_thr_005": None,
        }
    models = (row["models_json"] or {}).get("models", {}) if isinstance(row["models_json"], dict) else {}
    lstm = models.get("lstm_ae") or {}
    markov = models.get("markov") or {}
    return row["bundle_sha256"], {
        "lstm_thr_01": lstm.get("threshold_01"),
        "lstm_thr_005": lstm.get("threshold_005"),
        "markov_thr_01": markov.get("threshold_01"),
        "markov_thr_005": markov.get("threshold_005"),
    }

def _load_profiles_map(conn: Connection) -> dict[str, dict[str, Any]]:
    ap = schema.actor_profiles
    u = schema.app_users
    rows = conn.execute(
        select(
            ap.c.principal_key,
            ap.c.display_name,
            ap.c.entity_type,
            ap.c.criticality,
            ap.c.owner_team,
            ap.c.description,
            ap.c.tags_json,
            ap.c.sensitivity_mode,
            ap.c.lstm_thr_override,
            ap.c.markov_thr_override,
            ap.c.tuning_reason,
            ap.c.maintenance_until,
            ap.c.maintenance_reason,
            ap.c.created_at,
            ap.c.updated_at,
            ap.c.updated_by,
            u.c.username.label("updated_by_username"),
        ).select_from(ap.outerjoin(u, u.c.id == ap.c.updated_by))
    ).mappings().all()
    return {str(r["principal_key"]): dict(r) for r in rows}

def _rule_matches_principal(rule_pattern: str, principal_key: str) -> bool:
    sample_pattern = detector.principal_actor_pattern(principal_key)
    probe = f"{principal_key}/probe" if sample_pattern.endswith("/*") else principal_key
    return (
        detector.wildcard_match(principal_key, rule_pattern)
        or detector.wildcard_match(probe, rule_pattern)
        or rule_pattern == sample_pattern
    )

def _format_profile_fields(principal_key: str, prof: dict[str, Any] | None, now: datetime) -> dict[str, Any]:
    default_label = detector.default_principal_label(principal_key)
    inferred_type = detector.infer_entity_type(principal_key)
    if prof is None:
        return {
            "principal_key": principal_key,
            "display_name": default_label,
            "custom_display_name": None,
            "default_label": default_label,
            "has_profile": False,
            "entity_type": inferred_type,
            "entity_type_inferred": True,
            "criticality": "normal",
            "owner_team": None,
            "description": None,
            "tags": [],
            "sensitivity_mode": "inherit",
            "lstm_thr_override": None,
            "markov_thr_override": None,
            "tuning_reason": None,
            "maintenance_until": None,
            "maintenance_reason": None,
            "maintenance_active": False,
            "suggested_actor_pattern": detector.principal_actor_pattern(principal_key),
            "created_at": None,
            "updated_at": None,
            "updated_by": None,
        }

    maint_until: datetime | None = prof["maintenance_until"]
    maint_active = maint_until is not None and maint_until > now
    custom_name = prof["display_name"]
    raw_tags = prof["tags_json"] if isinstance(prof["tags_json"], list) else []
    return {
        "principal_key": principal_key,
        "display_name": custom_name or default_label,
        "custom_display_name": custom_name,
        "default_label": default_label,
        "has_profile": True,
        "entity_type": str(prof["entity_type"]),
        "entity_type_inferred": False,
        "criticality": str(prof["criticality"]),
        "owner_team": prof["owner_team"],
        "description": prof["description"],
        "tags": [str(t) for t in raw_tags],
        "sensitivity_mode": str(prof["sensitivity_mode"]),
        "lstm_thr_override": float(prof["lstm_thr_override"]) if prof["lstm_thr_override"] is not None else None,
        "markov_thr_override": float(prof["markov_thr_override"]) if prof["markov_thr_override"] is not None else None,
        "tuning_reason": prof["tuning_reason"],
        "maintenance_until": _iso(maint_until),
        "maintenance_reason": prof["maintenance_reason"],
        "maintenance_active": maint_active,
        "suggested_actor_pattern": detector.principal_actor_pattern(principal_key),
        "created_at": _iso(prof["created_at"]),
        "updated_at": _iso(prof["updated_at"]),
        "updated_by": prof.get("updated_by_username"),
    }

def _short_token(event_source: str, event_name_base: str) -> str:
    svc = event_source.split(".", 1)[0] if event_source else ""
    return f"{svc}:{event_name_base}" if svc else event_name_base

def _aggregate_dataset_principals(
    conn: Connection,
    *,
    dataset: str,
    bundle_sha256: str | None,
) -> dict[str, dict[str, Any]]:
    s = schema.sessions
    sc = schema.session_scores
    inc = schema.incidents

    sc_join = (
        and_(sc.c.session_id == s.c.session_id, sc.c.bundle_sha256 == bundle_sha256)
        if bundle_sha256 is not None
        else sc.c.session_id == s.c.session_id
    )
    inc_join = (
        and_(inc.c.session_id == s.c.session_id, inc.c.bundle_sha256 == bundle_sha256)
        if bundle_sha256 is not None
        else inc.c.session_id == s.c.session_id
    )

    rows = conn.execute(
        select(
            s.c.actor_key,
            s.c.started_at,
            s.c.ended_at,
            s.c.events,
            sc.c.id.label("score_id"),
            sc.c.skipped_empty,
            sc.c.lstm_mean,
            sc.c.markov_mean,
            sc.c.r3_alert,
            inc.c.id.label("incident_id"),
            inc.c.priority.label("incident_priority"),
            inc.c.status.label("incident_status"),
        )
        .select_from(s.outerjoin(sc, sc_join).outerjoin(inc, inc_join))
        .where(s.c.dataset == dataset)
    ).mappings().all()

    agg: dict[str, dict[str, Any]] = {}
    for r in rows:
        pkey = detector.canonical_principal(r["actor_key"])
        st = agg.get(pkey)
        if st is None:
            st = {
                "sessions_total": 0,
                "scored_sessions": 0,
                "events_total": 0,
                "first_seen_at": None,
                "last_seen_at": None,
                "incidents_total": 0,
                "incidents_open": 0,
                "incidents_high": 0,
                "incidents_medium": 0,
                "incidents_low": 0,
                "incidents_false_positive": 0,
                "incidents_suppressed": 0,
                "r3_sessions": 0,
                "lstm_vals": [],
                "markov_vals": [],
                "distinct_actor_keys": set(),
            }
            agg[pkey] = st

        st["sessions_total"] += 1
        st["events_total"] += int(r["events"] or 0)
        st["distinct_actor_keys"].add(r["actor_key"])
        started = r["started_at"]
        ended = r["ended_at"]
        if started is not None and (st["first_seen_at"] is None or started < st["first_seen_at"]):
            st["first_seen_at"] = started
        if ended is not None and (st["last_seen_at"] is None or ended > st["last_seen_at"]):
            st["last_seen_at"] = ended

        if r["score_id"] is not None and not r["skipped_empty"]:
            st["scored_sessions"] += 1
            if r["lstm_mean"] is not None:
                st["lstm_vals"].append(float(r["lstm_mean"]))
            if r["markov_mean"] is not None:
                st["markov_vals"].append(float(r["markov_mean"]))
            if r["r3_alert"]:
                st["r3_sessions"] += 1

        if r["incident_id"] is not None:
            st["incidents_total"] += 1
            pri = r["incident_priority"]
            if pri == "high":
                st["incidents_high"] += 1
            elif pri == "medium":
                st["incidents_medium"] += 1
            elif pri == "low":
                st["incidents_low"] += 1
            ist = r["incident_status"]
            if ist == "open":
                st["incidents_open"] += 1
            elif ist == "false_positive":
                st["incidents_false_positive"] += 1
            elif ist == "suppressed":
                st["incidents_suppressed"] += 1

    return agg

def _stats_dict(st: dict[str, Any] | None, active_suppressions: int) -> dict[str, Any]:
    if st is None:
        return {
            "sessions_total": 0,
            "scored_sessions": 0,
            "events_total": 0,
            "distinct_actor_keys": 0,
            "first_seen_at": None,
            "last_seen_at": None,
            "incidents_total": 0,
            "incidents_open": 0,
            "incidents_high": 0,
            "incidents_medium": 0,
            "incidents_low": 0,
            "incidents_false_positive": 0,
            "incidents_suppressed": 0,
            "r3_sessions": 0,
            "active_suppressions": active_suppressions,
            "lstm_mean_median": None,
            "lstm_mean_max": None,
            "markov_mean_median": None,
            "markov_mean_max": None,
        }
    lstm_vals: list[float] = st["lstm_vals"]
    markov_vals: list[float] = st["markov_vals"]
    return {
        "sessions_total": st["sessions_total"],
        "scored_sessions": st["scored_sessions"],
        "events_total": st["events_total"],
        "distinct_actor_keys": len(st["distinct_actor_keys"]),
        "first_seen_at": _iso(st["first_seen_at"]),
        "last_seen_at": _iso(st["last_seen_at"]),
        "incidents_total": st["incidents_total"],
        "incidents_open": st["incidents_open"],
        "incidents_high": st["incidents_high"],
        "incidents_medium": st["incidents_medium"],
        "incidents_low": st["incidents_low"],
        "incidents_false_positive": st["incidents_false_positive"],
        "incidents_suppressed": st["incidents_suppressed"],
        "r3_sessions": st["r3_sessions"],
        "active_suppressions": active_suppressions,
        "lstm_mean_median": round(float(median(lstm_vals)), 6) if lstm_vals else None,
        "lstm_mean_max": round(float(max(lstm_vals)), 6) if lstm_vals else None,
        "markov_mean_median": round(float(median(markov_vals)), 6) if markov_vals else None,
        "markov_mean_max": round(float(max(markov_vals)), 6) if markov_vals else None,
    }

def list_actors(
    conn: Connection,
    *,
    worker_name: str = "default",
    dataset: str = schema.DATASET_OWN,
    search: str | None = None,
    scope: str = "evaluated",
    entity_type: str | None = None,
    criticality: str | None = None,
    sensitivity_mode: str | None = None,
    limit: int = DEFAULT_ACTORS_LIMIT,
    offset: int = 0,
) -> dict[str, Any]:
    now = _utcnow()
    bundle_sha, base_thresholds = _active_bundle_info(conn, worker_name)
    profiles_map = _load_profiles_map(conn)
    discovered_map = _aggregate_dataset_principals(conn, dataset=dataset, bundle_sha256=bundle_sha)

    sr = schema.suppression_rules
    active_rule_patterns = [
        str(r.actor_pattern)
        for r in conn.execute(
            select(sr.c.actor_pattern).where(sr.c.is_active.is_(True), sr.c.expires_at > now)
        ).all()
    ]

    all_keys = sorted(set(discovered_map.keys()) | set(profiles_map.keys()))

    summary = {
        "total_all": len(all_keys),
        "evaluated": 0,
        "with_incidents": 0,
        "configured": 0,
        "in_maintenance": 0,
    }

    combined: list[dict[str, Any]] = []
    for pkey in all_keys:
        prof = profiles_map.get(pkey)
        st = discovered_map.get(pkey)
        active_sup = sum(1 for pat in active_rule_patterns if _rule_matches_principal(pat, pkey))
        item = _format_profile_fields(pkey, prof, now)
        stats = _stats_dict(st, active_sup)
        item["stats"] = stats
        if prof is not None and st is not None:
            item["source"] = "both"
        elif prof is not None:
            item["source"] = "manual"
        else:
            item["source"] = "discovered"

        if stats["scored_sessions"] > 0 or item["has_profile"]:
            summary["evaluated"] += 1
        if stats["incidents_total"] > 0:
            summary["with_incidents"] += 1
        if item["has_profile"]:
            summary["configured"] += 1
        if item["maintenance_active"]:
            summary["in_maintenance"] += 1

        combined.append(item)

    filtered: list[dict[str, Any]] = []
    q = search.strip().lower() if search and search.strip() else None
    for item in combined:
        st = item["stats"]
        if scope == "evaluated" and not (st["scored_sessions"] > 0 or item["has_profile"]):
            continue
        if scope == "with_incidents" and st["incidents_total"] == 0:
            continue
        if scope == "configured" and not item["has_profile"]:
            continue

        if entity_type and item["entity_type"] != entity_type:
            continue
        if criticality and item["criticality"] != criticality:
            continue
        if sensitivity_mode and item["sensitivity_mode"] != sensitivity_mode:
            continue
        if q:
            haystack = " ".join([
                item["principal_key"],
                item["display_name"] or "",
                item["owner_team"] or "",
                item["description"] or "",
                " ".join(item["tags"]),
            ]).lower()
            if q not in haystack:
                continue
        filtered.append(item)

    filtered.sort(
        key=lambda it: (
            -it["stats"]["incidents_open"],
            -it["stats"]["incidents_high"],
            -it["stats"]["incidents_total"],
            -it["stats"]["scored_sessions"],
            -it["stats"]["sessions_total"],
            it["principal_key"],
        )
    )

    total = len(filtered)
    page = filtered[offset : offset + limit]
    return {
        "dataset": dataset,
        "scope": scope,
        "total": total,
        "limit": limit,
        "offset": offset,
        "summary": summary,
        "base_thresholds": base_thresholds,
        "items": page,
    }

def _principal_match_clause(col, principal_key: str):
    pattern = detector.principal_actor_pattern(principal_key)
    if pattern.endswith("/*"):
        prefix = queries._escape_like(principal_key) + "/%"
        return (col == principal_key) | col.like(prefix, escape="\\")
    return col == principal_key

def get_actor_detail(
    conn: Connection,
    *,
    principal_key: str,
    worker_name: str = "default",
    dataset: str = schema.DATASET_OWN,
    sessions_limit: int = 20,
    incidents_limit: int = 25,
) -> dict[str, Any] | None:
    pkey = detector.canonical_principal(principal_key)
    if not pkey:
        return None
    now = _utcnow()
    bundle_sha, base_thresholds = _active_bundle_info(conn, worker_name)

    ap = schema.actor_profiles
    u = schema.app_users
    prof_row = conn.execute(
        select(
            ap.c.principal_key,
            ap.c.display_name,
            ap.c.entity_type,
            ap.c.criticality,
            ap.c.owner_team,
            ap.c.description,
            ap.c.tags_json,
            ap.c.sensitivity_mode,
            ap.c.lstm_thr_override,
            ap.c.markov_thr_override,
            ap.c.tuning_reason,
            ap.c.maintenance_until,
            ap.c.maintenance_reason,
            ap.c.created_at,
            ap.c.updated_at,
            ap.c.updated_by,
            u.c.username.label("updated_by_username"),
        )
        .select_from(ap.outerjoin(u, u.c.id == ap.c.updated_by))
        .where(ap.c.principal_key == pkey)
    ).mappings().first()
    prof = dict(prof_row) if prof_row is not None else None

    s = schema.sessions
    sc = schema.session_scores
    inc = schema.incidents
    sc_join = (
        and_(sc.c.session_id == s.c.session_id, sc.c.bundle_sha256 == bundle_sha)
        if bundle_sha is not None
        else sc.c.session_id == s.c.session_id
    )
    inc_join = (
        and_(inc.c.session_id == s.c.session_id, inc.c.bundle_sha256 == bundle_sha)
        if bundle_sha is not None
        else inc.c.session_id == s.c.session_id
    )

    sess_rows = conn.execute(
        select(
            s.c.session_id,
            s.c.actor_key,
            s.c.started_at,
            s.c.ended_at,
            s.c.events,
            s.c.end_reason,
            sc.c.id.label("score_id"),
            sc.c.skipped_empty,
            sc.c.lstm_mean,
            sc.c.markov_mean,
            sc.c.r1_alert,
            sc.c.r2_alert,
            sc.c.r3_alert,
            sc.c.priority.label("score_priority"),
            sc.c.threshold_tier.label("score_tier"),
            inc.c.id.label("incident_id"),
            inc.c.priority.label("incident_priority"),
            inc.c.priority_reason.label("incident_reason"),
            inc.c.threshold_tier.label("incident_tier"),
            inc.c.signature_summary.label("incident_signature"),
            inc.c.status.label("incident_status"),
            inc.c.analyst_note.label("incident_note"),
            inc.c.suppressed_by_rule_id,
            inc.c.created_at.label("incident_created_at"),
        )
        .select_from(s.outerjoin(sc, sc_join).outerjoin(inc, inc_join))
        .where(s.c.dataset == dataset, _principal_match_clause(s.c.actor_key, pkey))
        .order_by(s.c.started_at.desc(), s.c.session_id.desc())
    ).mappings().all()

    if prof is None and not sess_rows:
        return None

    st: dict[str, Any] | None = None
    recent_sessions: list[dict[str, Any]] = []
    recent_incidents: list[dict[str, Any]] = []
    recent_actor_keys: list[str] = []
    seen_actor_keys: set[str] = set()

    if sess_rows:
        st = {
            "sessions_total": 0,
            "scored_sessions": 0,
            "events_total": 0,
            "first_seen_at": None,
            "last_seen_at": None,
            "incidents_total": 0,
            "incidents_open": 0,
            "incidents_high": 0,
            "incidents_medium": 0,
            "incidents_low": 0,
            "incidents_false_positive": 0,
            "incidents_suppressed": 0,
            "r3_sessions": 0,
            "lstm_vals": [],
            "markov_vals": [],
            "distinct_actor_keys": set(),
        }
        for r in sess_rows:
            st["sessions_total"] += 1
            st["events_total"] += int(r["events"] or 0)
            ak = str(r["actor_key"])
            st["distinct_actor_keys"].add(ak)
            if ak not in seen_actor_keys and len(recent_actor_keys) < 5:
                seen_actor_keys.add(ak)
                recent_actor_keys.append(ak)

            if r["started_at"] is not None and (st["first_seen_at"] is None or r["started_at"] < st["first_seen_at"]):
                st["first_seen_at"] = r["started_at"]
            if r["ended_at"] is not None and (st["last_seen_at"] is None or r["ended_at"] > st["last_seen_at"]):
                st["last_seen_at"] = r["ended_at"]

            if r["score_id"] is not None and not r["skipped_empty"]:
                st["scored_sessions"] += 1
                if r["lstm_mean"] is not None:
                    st["lstm_vals"].append(float(r["lstm_mean"]))
                if r["markov_mean"] is not None:
                    st["markov_vals"].append(float(r["markov_mean"]))
                if r["r3_alert"]:
                    st["r3_sessions"] += 1

            if r["incident_id"] is not None:
                st["incidents_total"] += 1
                pri = r["incident_priority"]
                if pri == "high":
                    st["incidents_high"] += 1
                elif pri == "medium":
                    st["incidents_medium"] += 1
                elif pri == "low":
                    st["incidents_low"] += 1
                ist = r["incident_status"]
                if ist == "open":
                    st["incidents_open"] += 1
                elif ist == "false_positive":
                    st["incidents_false_positive"] += 1
                elif ist == "suppressed":
                    st["incidents_suppressed"] += 1

                if len(recent_incidents) < incidents_limit:
                    recent_incidents.append({
                        "id": int(r["incident_id"]),
                        "session_id": r["session_id"],
                        "actor_key": ak,
                        "session_started_at": _iso(r["started_at"]),
                        "priority": pri,
                        "priority_reason": r["incident_reason"],
                        "priority_explanation": queries.priority_explanation(r["incident_reason"]),
                        "threshold_tier": r["incident_tier"],
                        "signature_summary": r["incident_signature"],
                        "status": ist,
                        "suppressed_by_rule_id": int(r["suppressed_by_rule_id"]) if r["suppressed_by_rule_id"] is not None else None,
                        "analyst_note": r["incident_note"],
                        "created_at": _iso(r["incident_created_at"]),
                    })

            if len(recent_sessions) < sessions_limit:
                recent_sessions.append({
                    "session_id": r["session_id"],
                    "actor_key": ak,
                    "started_at": _iso(r["started_at"]),
                    "ended_at": _iso(r["ended_at"]),
                    "events": int(r["events"] or 0),
                    "end_reason": r["end_reason"],
                    "scored": r["score_id"] is not None,
                    "skipped_empty": bool(r["skipped_empty"]) if r["score_id"] is not None else False,
                    "lstm_mean": float(r["lstm_mean"]) if r["lstm_mean"] is not None else None,
                    "markov_mean": float(r["markov_mean"]) if r["markov_mean"] is not None else None,
                    "priority": r["score_priority"],
                    "threshold_tier": r["score_tier"],
                    "r1_alert": bool(r["r1_alert"]) if r["score_id"] is not None else False,
                    "r2_alert": bool(r["r2_alert"]) if r["score_id"] is not None else False,
                    "r3_alert": bool(r["r3_alert"]) if r["score_id"] is not None else False,
                    "incident_id": int(r["incident_id"]) if r["incident_id"] is not None else None,
                    "incident_status": r["incident_status"],
                })

    sample_sids = [str(r["session_id"]) for r in sess_rows[:BASELINE_SAMPLE_SESSIONS]]
    top_tokens: list[dict[str, Any]] = []
    top_regions: list[dict[str, Any]] = []
    sample_events_count = 0
    error_events_count = 0
    read_only_count = 0
    read_only_known = 0

    if sample_sids:
        e = schema.events
        ev_rows = conn.execute(
            select(e.c.event_source, e.c.event_name_base, e.c.aws_region, e.c.error_code, e.c.read_only)
            .where(e.c.dataset == dataset, e.c.session_id.in_(sample_sids))
        ).all()
        tok_counts: Counter[str] = Counter()
        tok_ro: Counter[str] = Counter()
        reg_counts: Counter[str] = Counter()
        for ev in ev_rows:
            sample_events_count += 1
            tok = _short_token(str(ev.event_source or ""), str(ev.event_name_base or ""))
            tok_counts[tok] += 1
            if ev.read_only is True:
                tok_ro[tok] += 1
                read_only_count += 1
                read_only_known += 1
            elif ev.read_only is False:
                read_only_known += 1
            if ev.aws_region:
                reg_counts[str(ev.aws_region)] += 1
            if ev.error_code:
                error_events_count += 1

        top_tokens = [
            {
                "token": tok,
                "count": int(cnt),
                "read_only_ratio": round(tok_ro[tok] / cnt, 3) if cnt > 0 else None,
            }
            for tok, cnt in tok_counts.most_common(10)
        ]
        top_regions = [
            {"region": reg, "count": int(cnt)}
            for reg, cnt in reg_counts.most_common(8)
        ]

    all_suppressions = queries.list_suppressions(conn, active_only=False)["items"]
    matching_suppressions = [
        rule for rule in all_suppressions if _rule_matches_principal(str(rule["actor_pattern"]), pkey)
    ]
    active_sup_count = sum(1 for r in matching_suppressions if r["is_effective"])

    item = _format_profile_fields(pkey, prof, now)
    item["source"] = "both" if (prof is not None and st is not None) else ("manual" if prof is not None else "discovered")
    item["stats"] = _stats_dict(st, active_sup_count)
    item["dataset"] = dataset
    item["base_thresholds"] = base_thresholds
    item["baseline"] = {
        "sample_sessions_count": len(sample_sids),
        "sample_events_count": sample_events_count,
        "error_events_count": error_events_count,
        "read_only_ratio": round(read_only_count / read_only_known, 3) if read_only_known > 0 else None,
        "top_tokens": top_tokens,
        "regions": top_regions,
        "recent_actor_keys": recent_actor_keys,
    }
    item["recent_incidents"] = recent_incidents
    item["recent_sessions"] = recent_sessions
    item["suppressions"] = matching_suppressions
    return item

def create_actor_profile(
    conn: Connection,
    *,
    principal_key: str,
    user_id: int,
    display_name: str | None = None,
    entity_type: str = "unknown",
    criticality: str = "normal",
    owner_team: str | None = None,
    description: str | None = None,
    tags: list[str] | None = None,
    sensitivity_mode: str = "inherit",
    lstm_thr_override: float | None = None,
    markov_thr_override: float | None = None,
    tuning_reason: str | None = None,
    maintenance_until: datetime | None = None,
    maintenance_reason: str | None = None,
) -> dict[str, Any]:
    pkey = detector.canonical_principal(principal_key)
    if not pkey:
        raise ActorProfileValidationError("principal_key не может быть пустым")
    if entity_type not in schema.ACTOR_ENTITY_TYPES:
        raise ActorProfileValidationError(f"недопустимый entity_type: {entity_type!r}")
    if criticality not in schema.ACTOR_CRITICALITIES:
        raise ActorProfileValidationError(f"недопустимая criticality: {criticality!r}")

    norm_tags = _normalize_tags(tags)
    _validate_tuning(
        sensitivity_mode=sensitivity_mode,
        lstm_thr_override=lstm_thr_override,
        markov_thr_override=markov_thr_override,
        tuning_reason=tuning_reason,
        maintenance_until=maintenance_until,
    )

    ap = schema.actor_profiles
    existing = conn.execute(
        select(ap.c.principal_key).where(ap.c.principal_key == pkey)
    ).first()
    if existing is not None:
        raise ActorProfileConflictError(f"профиль для субъекта {pkey!r} уже существует")

    now = _utcnow()
    conn.execute(
        ap.insert().values(
            principal_key=pkey,
            display_name=(display_name.strip() or None) if display_name is not None else None,
            entity_type=entity_type,
            criticality=criticality,
            owner_team=(owner_team.strip() or None) if owner_team is not None else None,
            description=(description.strip() or None) if description is not None else None,
            tags_json=norm_tags,
            sensitivity_mode=sensitivity_mode,
            lstm_thr_override=lstm_thr_override,
            markov_thr_override=markov_thr_override,
            tuning_reason=(tuning_reason.strip() or None) if tuning_reason is not None else None,
            maintenance_until=maintenance_until,
            maintenance_reason=(maintenance_reason.strip() or None) if maintenance_reason is not None else None,
            created_at=now,
            updated_at=now,
            updated_by=user_id,
        )
    )
    prof_map = _load_profiles_map(conn)
    return _format_profile_fields(pkey, prof_map[pkey], now)

def upsert_actor_profile(
    conn: Connection,
    *,
    principal_key: str,
    user_id: int,
    fields: dict[str, Any],
) -> dict[str, Any]:
    pkey = detector.canonical_principal(principal_key)
    if not pkey:
        raise ActorProfileValidationError("principal_key не может быть пустым")

    ap = schema.actor_profiles
    existing = conn.execute(select(ap).where(ap.c.principal_key == pkey)).mappings().first()

    cur = {
        "display_name": existing["display_name"] if existing else None,
        "entity_type": existing["entity_type"] if existing else detector.infer_entity_type(pkey),
        "criticality": existing["criticality"] if existing else "normal",
        "owner_team": existing["owner_team"] if existing else None,
        "description": existing["description"] if existing else None,
        "tags_json": list(existing["tags_json"]) if (existing and isinstance(existing["tags_json"], list)) else [],
        "sensitivity_mode": existing["sensitivity_mode"] if existing else "inherit",
        "lstm_thr_override": existing["lstm_thr_override"] if existing else None,
        "markov_thr_override": existing["markov_thr_override"] if existing else None,
        "tuning_reason": existing["tuning_reason"] if existing else None,
        "maintenance_until": existing["maintenance_until"] if existing else None,
        "maintenance_reason": existing["maintenance_reason"] if existing else None,
    }

    for text_field in ("display_name", "owner_team", "description", "tuning_reason", "maintenance_reason"):
        if text_field in fields:
            val = fields[text_field]
            cur[text_field] = (str(val).strip() or None) if val is not None else None

    if "entity_type" in fields and fields["entity_type"] is not None:
        if fields["entity_type"] not in schema.ACTOR_ENTITY_TYPES:
            raise ActorProfileValidationError(f"недопустимый entity_type: {fields['entity_type']!r}")
        cur["entity_type"] = fields["entity_type"]

    if "criticality" in fields and fields["criticality"] is not None:
        if fields["criticality"] not in schema.ACTOR_CRITICALITIES:
            raise ActorProfileValidationError(f"недопустимая criticality: {fields['criticality']!r}")
        cur["criticality"] = fields["criticality"]

    if "tags" in fields and fields["tags"] is not None:
        cur["tags_json"] = _normalize_tags(fields["tags"])

    if "sensitivity_mode" in fields and fields["sensitivity_mode"] is not None:
        cur["sensitivity_mode"] = fields["sensitivity_mode"]
        if cur["sensitivity_mode"] != "custom":
            if "lstm_thr_override" not in fields:
                cur["lstm_thr_override"] = None
            if "markov_thr_override" not in fields:
                cur["markov_thr_override"] = None

    if "lstm_thr_override" in fields:
        cur["lstm_thr_override"] = fields["lstm_thr_override"]
    if "markov_thr_override" in fields:
        cur["markov_thr_override"] = fields["markov_thr_override"]
    if "maintenance_until" in fields:
        cur["maintenance_until"] = fields["maintenance_until"]
        if cur["maintenance_until"] is None and "maintenance_reason" not in fields:
            cur["maintenance_reason"] = None

    _validate_tuning(
        sensitivity_mode=str(cur["sensitivity_mode"]),
        lstm_thr_override=cur["lstm_thr_override"],
        markov_thr_override=cur["markov_thr_override"],
        tuning_reason=cur["tuning_reason"],
        maintenance_until=cur["maintenance_until"],
    )

    now = _utcnow()
    stmt = pg_insert(ap).values(
        principal_key=pkey,
        **cur,
        created_at=now,
        updated_at=now,
        updated_by=user_id,
    ).on_conflict_do_update(
        index_elements=[ap.c.principal_key],
        set_={**cur, "updated_at": now, "updated_by": user_id},
    )
    conn.execute(stmt)
    prof_map = _load_profiles_map(conn)
    return _format_profile_fields(pkey, prof_map[pkey], now)

def delete_actor_profile(conn: Connection, *, principal_key: str) -> bool:
    pkey = detector.canonical_principal(principal_key)
    if not pkey:
        return False
    ap = schema.actor_profiles
    res = conn.execute(delete(ap).where(ap.c.principal_key == pkey))
    return bool(res.rowcount)
