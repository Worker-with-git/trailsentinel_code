from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Connection

from ..features import slices
from ..store import schema
from ..worker import replay as worker_replay
from . import queries

__all__ = [
    "ITEM_STATUS_FILTERS",
    "DEFAULT_RUNS_LIMIT",
    "MAX_RUNS_LIMIT",
    "DEFAULT_ITEMS_LIMIT",
    "MAX_ITEMS_LIMIT",
    "MAX_STEP_COUNT",
    "ReplayStateConflictError",
    "get_sources",
    "create_run",
    "list_runs",
    "get_run",
    "pause_run",
    "resume_run",
    "step_run",
    "stop_run",
    "delete_run",
]

ITEM_STATUS_FILTERS = ("all", "pending", "scored", "skipped")
DEFAULT_RUNS_LIMIT = 50
MAX_RUNS_LIMIT = 200
DEFAULT_ITEMS_LIMIT = 100
MAX_ITEMS_LIMIT = 500
MAX_STEP_COUNT = 20

class ReplayStateConflictError(worker_replay.ReplayError):
    pass

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def _iso(dt: datetime | None) -> str | None:
    return slices.iso(dt) if dt is not None else None

def _rate(num: int, den: int) -> float | None:
    return round(num / den, 6) if den > 0 else None

def _worker_info(conn: Connection, worker_name: str) -> tuple[bool, str | None]:
    ws = schema.worker_state
    row = conn.execute(
        select(ws.c.ready, ws.c.bundle_sha256).where(ws.c.worker_name == worker_name)
    ).first()
    if row is None:
        return False, queries._active_bundle_sha(conn, worker_name)
    ready = bool(row.ready)
    bundle_sha = str(row.bundle_sha256) if row.bundle_sha256 else queries._active_bundle_sha(conn, worker_name)
    return ready, bundle_sha

def _serialize_run_header(r: Any) -> dict[str, Any]:
    total = int(r["total_sessions"] or 0)
    processed = int(r["processed_sessions"] or 0)
    progress_pct = round(100.0 * processed / total, 2) if total > 0 else 0.0
    return {
        "id": int(r["id"]),
        "name": r["name"],
        "source_batch": r["source_batch"],
        "include_background": bool(r["include_background"]),
        "background_limit": int(r["background_limit"]),
        "speed": float(r["speed"]),
        "status": r["status"],
        "total_sessions": total,
        "processed_sessions": processed,
        "pending_steps": int(r["pending_steps"] or 0),
        "progress_pct": progress_pct,
        "bundle_sha256": r["bundle_sha256"],
        "error": r["error"],
        "created_by": int(r["created_by"]) if r["created_by"] is not None else None,
        "created_by_username": r.get("created_by_username"),
        "created_at": _iso(r["created_at"]),
        "started_at": _iso(r["started_at"]),
        "finished_at": _iso(r["finished_at"]),
        "updated_at": _iso(r["updated_at"]),
    }

def _compute_run_metrics(item_rows: Sequence[Any]) -> dict[str, Any]:
    total = len(item_rows)
    scored = 0
    skipped = 0
    pending = 0

    attacks_total = 0
    attacks_processed = 0
    attacks_strict = 0
    attacks_sensitive = 0
    attacks_any = 0

    benign_total = 0
    benign_processed = 0
    fp_strict = 0
    fp_sensitive = 0
    fp_any = 0

    bg_total = 0
    bg_processed = 0
    bg_fp_strict = 0
    bg_fp_sensitive = 0

    inept_total = 0
    inept_processed = 0
    inept_fp_strict = 0
    inept_fp_sensitive = 0

    by_priority = {"high": 0, "medium": 0, "low": 0, "normal": 0, "skipped": 0}
    family_stats: dict[str, dict[str, Any]] = {}

    for row in item_rows:
        st = str(row["status"])
        is_attack = bool(row["is_attack"])
        ds = str(row["dataset"])
        prio = row["priority"]
        fam = worker_replay.extract_family(row["scenario_name"])

        is_strict = prio == "high"
        is_sensitive = prio in ("high", "medium")
        is_any = prio in ("high", "medium", "low")

        if st == "pending":
            pending += 1
        elif st == "skipped":
            skipped += 1
            by_priority["skipped"] += 1
        else:
            scored += 1
            if prio in ("high", "medium", "low"):
                by_priority[prio] += 1
            else:
                by_priority["normal"] += 1

        if is_attack:
            attacks_total += 1
            if st == "scored":
                attacks_processed += 1
                if is_strict:
                    attacks_strict += 1
                if is_sensitive:
                    attacks_sensitive += 1
                if is_any:
                    attacks_any += 1
        else:
            benign_total += 1
            if st == "scored":
                benign_processed += 1
                if is_strict:
                    fp_strict += 1
                if is_sensitive:
                    fp_sensitive += 1
                if is_any:
                    fp_any += 1

        if ds == schema.DATASET_OWN:
            bg_total += 1
            if st == "scored":
                bg_processed += 1
                if is_strict:
                    bg_fp_strict += 1
                if is_sensitive:
                    bg_fp_sensitive += 1
        elif fam == worker_replay.INEPT_FAMILY:
            inept_total += 1
            if st == "scored":
                inept_processed += 1
                if is_strict:
                    inept_fp_strict += 1
                if is_sensitive:
                    inept_fp_sensitive += 1

        if fam:
            entry = family_stats.get(fam)
            if entry is None:
                entry = {
                    "family": fam,
                    "is_attack": is_attack,
                    "total": 0,
                    "processed": 0,
                    "detected_strict": 0,
                    "detected_sensitive": 0,
                    "detected_any": 0,
                }
                family_stats[fam] = entry
            entry["total"] += 1
            if st == "scored":
                entry["processed"] += 1
                if is_strict:
                    entry["detected_strict"] += 1
                if is_sensitive:
                    entry["detected_sensitive"] += 1
                if is_any:
                    entry["detected_any"] += 1

    by_family = []
    for fam in sorted(family_stats, key=lambda k: (not family_stats[k]["is_attack"], k)):
        entry = family_stats[fam]
        proc = entry["processed"]
        by_family.append(
            {
                **entry,
                "rate_strict": _rate(entry["detected_strict"], proc),
                "rate_sensitive": _rate(entry["detected_sensitive"], proc),
            }
        )

    return {
        "total": total,
        "processed": scored + skipped,
        "pending": pending,
        "scored": scored,
        "skipped": skipped,
        "attacks_total": attacks_total,
        "attacks_processed": attacks_processed,
        "attacks_detected_strict": attacks_strict,
        "attacks_detected_sensitive": attacks_sensitive,
        "attacks_detected_any": attacks_any,
        "recall_strict": _rate(attacks_strict, attacks_processed),
        "recall_sensitive": _rate(attacks_sensitive, attacks_processed),
        "benign_total": benign_total,
        "benign_processed": benign_processed,
        "false_positives_strict": fp_strict,
        "false_positives_sensitive": fp_sensitive,
        "false_positives_any": fp_any,
        "fpr_strict": _rate(fp_strict, benign_processed),
        "fpr_sensitive": _rate(fp_sensitive, benign_processed),
        "background": {
            "total": bg_total,
            "processed": bg_processed,
            "false_positives_strict": bg_fp_strict,
            "false_positives_sensitive": bg_fp_sensitive,
            "fpr_strict": _rate(bg_fp_strict, bg_processed),
            "fpr_sensitive": _rate(bg_fp_sensitive, bg_processed),
        },
        "control_inept": {
            "total": inept_total,
            "processed": inept_processed,
            "false_positives_strict": inept_fp_strict,
            "false_positives_sensitive": inept_fp_sensitive,
            "fpr_strict": _rate(inept_fp_strict, inept_processed),
            "fpr_sensitive": _rate(inept_fp_sensitive, inept_processed),
        },
        "by_priority": by_priority,
        "by_family": by_family,
    }

def _enrich_score(score_json: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(score_json, dict):
        return None
    out = dict(score_json)
    if "priority_explanation" not in out:
        out["priority_explanation"] = queries.priority_explanation(out.get("priority_reason"))
    return out

def get_sources(
    conn: Connection,
    *,
    data_dir: Path,
    worker_name: str,
) -> dict[str, Any]:
    worker_ready, bundle_sha = _worker_info(conn, worker_name)
    sources = worker_replay.list_replay_sources(conn, data_dir, bundle_sha256=bundle_sha)
    return {
        **sources,
        "worker_ready": worker_ready,
        "bundle_sha256": bundle_sha,
    }

def create_run(
    conn: Connection,
    *,
    data_dir: Path,
    worker_name: str,
    user_id: int,
    source_batch: str,
    name: str | None = None,
    include_background: bool = True,
    background_limit: int = worker_replay.DEFAULT_BACKGROUND_LIMIT,
    speed: float = 1.0,
    mix_mode: str = worker_replay.DEFAULT_MIX_MODE,
    families: Sequence[str] | None = None,
    auto_start: bool = True,
) -> dict[str, Any]:
    if not (worker_replay.MIN_SPEED <= float(speed) <= worker_replay.MAX_SPEED):
        raise worker_replay.ReplayValidationError(
            f"скорость должна быть в диапазоне {worker_replay.MIN_SPEED}..{worker_replay.MAX_SPEED}"
        )
    bg_limit = int(background_limit) if include_background else 0
    if bg_limit < 0 or bg_limit > worker_replay.MAX_BACKGROUND_LIMIT:
        raise worker_replay.ReplayValidationError(
            f"background_limit должен быть в диапазоне 0..{worker_replay.MAX_BACKGROUND_LIMIT}"
        )
    if mix_mode not in worker_replay.MIX_MODES:
        raise worker_replay.ReplayValidationError(
            f"недопустимый mix_mode {mix_mode!r}; разрешены: {', '.join(worker_replay.MIX_MODES)}"
        )

    _, bundle_sha = _worker_info(conn, worker_name)
    syn_items = worker_replay.resolve_batch_sessions(
        conn, data_dir, source_batch, families=families
    )
    bg_items = (
        worker_replay.select_background_sessions(conn, bg_limit, bundle_sha256=bundle_sha)
        if include_background and bg_limit > 0
        else []
    )

    ordered_raw = worker_replay.mix_replay_sessions(syn_items, bg_items, mix_mode=mix_mode)
    seen: set[str] = set()
    ordered: list[dict[str, Any]] = []
    for item in ordered_raw:
        sid = str(item["session_id"])
        if sid in seen:
            continue
        seen.add(sid)
        ordered.append(item)

    if not ordered:
        raise worker_replay.ReplayValidationError("не удалось сформировать ни одной сессии для прогона")

    now = _utcnow()
    clean_name = (name or "").strip() or f"Replay {source_batch.strip()}"
    initial_status = "running" if auto_start else "paused"

    rr = schema.replay_runs
    run_id = conn.execute(
        insert(rr)
        .values(
            name=clean_name,
            source_batch=source_batch.strip(),
            include_background=bool(include_background),
            background_limit=bg_limit,
            speed=float(speed),
            status=initial_status,
            total_sessions=len(ordered),
            processed_sessions=0,
            pending_steps=0,
            bundle_sha256=bundle_sha,
            error=None,
            created_by=user_id,
            created_at=now,
            started_at=now if auto_start else None,
            finished_at=None,
            updated_at=now,
        )
        .returning(rr.c.id)
    ).scalar_one()

    ri = schema.replay_items
    conn.execute(
        insert(ri),
        [
            {
                "run_id": int(run_id),
                "seq_no": idx,
                "session_id": item["session_id"],
                "dataset": item["dataset"],
                "is_attack": bool(item["is_attack"]),
                "scenario_name": item["scenario_name"],
                "status": "pending",
            }
            for idx, item in enumerate(ordered, start=1)
        ],
    )

    detail = get_run(conn, run_id=int(run_id))
    assert detail is not None
    detail["mix_mode"] = mix_mode
    return detail

def list_runs(
    conn: Connection,
    *,
    limit: int = DEFAULT_RUNS_LIMIT,
    offset: int = 0,
) -> dict[str, Any]:
    rr = schema.replay_runs
    ri = schema.replay_items
    u = schema.app_users
    lim = max(1, min(int(limit), MAX_RUNS_LIMIT))
    off = max(0, int(offset))

    total_runs = int(conn.execute(select(func.count()).select_from(rr)).scalar_one())
    rows = conn.execute(
        select(rr, u.c.username.label("created_by_username"))
        .select_from(rr.outerjoin(u, u.c.id == rr.c.created_by))
        .order_by(rr.c.id.desc())
        .limit(lim)
        .offset(off)
    ).mappings().all()

    run_ids = [int(r["id"]) for r in rows]
    items_by_run: dict[int, list[Any]] = {rid: [] for rid in run_ids}
    if run_ids:
        irows = conn.execute(
            select(
                ri.c.run_id,
                ri.c.dataset,
                ri.c.is_attack,
                ri.c.scenario_name,
                ri.c.status,
                ri.c.priority,
            ).where(ri.c.run_id.in_(run_ids))
        ).mappings().all()
        for ir in irows:
            items_by_run[int(ir["run_id"])].append(ir)

    out_runs = []
    for r in rows:
        rid = int(r["id"])
        metrics = _compute_run_metrics(items_by_run.get(rid, ()))
        out_runs.append(
            {
                **_serialize_run_header(r),
                "summary": {
                    "attacks_total": metrics["attacks_total"],
                    "attacks_processed": metrics["attacks_processed"],
                    "attacks_detected_strict": metrics["attacks_detected_strict"],
                    "attacks_detected_sensitive": metrics["attacks_detected_sensitive"],
                    "benign_total": metrics["benign_total"],
                    "benign_processed": metrics["benign_processed"],
                    "false_positives_strict": metrics["false_positives_strict"],
                    "false_positives_sensitive": metrics["false_positives_sensitive"],
                    "by_priority": metrics["by_priority"],
                },
            }
        )

    return {
        "items": out_runs,
        "total": total_runs,
        "limit": lim,
        "offset": off,
        "has_more": off + len(out_runs) < total_runs,
    }

def get_run(
    conn: Connection,
    *,
    run_id: int,
    item_status: str = "all",
    only_alerts: bool = False,
    limit: int = DEFAULT_ITEMS_LIMIT,
    offset: int = 0,
) -> dict[str, Any] | None:
    if item_status not in ITEM_STATUS_FILTERS:
        raise worker_replay.ReplayValidationError(
            f"недопустимый статус элемента {item_status!r}; разрешены: {', '.join(ITEM_STATUS_FILTERS)}"
        )

    rr = schema.replay_runs
    ri = schema.replay_items
    s = schema.sessions
    u = schema.app_users

    rrow = conn.execute(
        select(rr, u.c.username.label("created_by_username"))
        .select_from(rr.outerjoin(u, u.c.id == rr.c.created_by))
        .where(rr.c.id == run_id)
    ).mappings().first()
    if rrow is None:
        return None

    all_meta = conn.execute(
        select(
            ri.c.dataset,
            ri.c.is_attack,
            ri.c.scenario_name,
            ri.c.status,
            ri.c.priority,
        ).where(ri.c.run_id == run_id)
    ).mappings().all()
    metrics = _compute_run_metrics(all_meta)

    lim = max(1, min(int(limit), MAX_ITEMS_LIMIT))
    off = max(0, int(offset))

    conds = [ri.c.run_id == run_id]
    if item_status != "all":
        conds.append(ri.c.status == item_status)
    if only_alerts:
        conds.append(ri.c.priority.is_not(None))

    filtered_total = int(
        conn.execute(select(func.count()).select_from(ri).where(*conds)).scalar_one()
    )
    page_rows = conn.execute(
        select(
            ri.c.id,
            ri.c.seq_no,
            ri.c.session_id,
            ri.c.dataset,
            ri.c.is_attack,
            ri.c.scenario_name,
            ri.c.status,
            ri.c.replayed_at,
            ri.c.priority,
            ri.c.threshold_tier,
            ri.c.score_json,
            s.c.actor_key,
            s.c.started_at,
            s.c.ended_at,
            s.c.events.label("session_events"),
        )
        .select_from(ri.join(s, s.c.session_id == ri.c.session_id))
        .where(*conds)
        .order_by(ri.c.seq_no.asc())
        .limit(lim)
        .offset(off)
    ).mappings().all()

    items = []
    for ir in page_rows:
        duration_s = max(0.0, (ir["ended_at"] - ir["started_at"]).total_seconds())
        items.append(
            {
                "id": int(ir["id"]),
                "seq_no": int(ir["seq_no"]),
                "session_id": ir["session_id"],
                "dataset": ir["dataset"],
                "actor_key": ir["actor_key"],
                "started_at": _iso(ir["started_at"]),
                "ended_at": _iso(ir["ended_at"]),
                "duration_seconds": round(duration_s, 3),
                "events": int(ir["session_events"]),
                "is_attack": bool(ir["is_attack"]),
                "scenario_name": ir["scenario_name"],
                "family": worker_replay.extract_family(ir["scenario_name"]),
                "status": ir["status"],
                "replayed_at": _iso(ir["replayed_at"]),
                "priority": ir["priority"],
                "threshold_tier": ir["threshold_tier"],
                "score": _enrich_score(ir["score_json"]),
            }
        )

    return {
        **_serialize_run_header(rrow),
        "metrics": metrics,
        "items": items,
        "items_total": filtered_total,
        "items_limit": lim,
        "items_offset": off,
        "items_has_more": off + len(items) < filtered_total,
    }

def _lock_run_row(conn: Connection, run_id: int) -> Any | None:
    rr = schema.replay_runs
    return conn.execute(select(rr).where(rr.c.id == run_id).with_for_update()).mappings().first()

def pause_run(conn: Connection, *, run_id: int) -> dict[str, Any] | None:
    row = _lock_run_row(conn, run_id)
    if row is None:
        return None
    if row["status"] in ("completed", "stopped"):
        raise ReplayStateConflictError(f"нельзя поставить на паузу прогон в статусе {row['status']!r}")
    now = _utcnow()
    conn.execute(
        update(schema.replay_runs)
        .where(schema.replay_runs.c.id == run_id)
        .values(status="paused", pending_steps=0, updated_at=now)
    )
    return get_run(conn, run_id=run_id)

def resume_run(
    conn: Connection,
    *,
    run_id: int,
    speed: float | None = None,
) -> dict[str, Any] | None:
    row = _lock_run_row(conn, run_id)
    if row is None:
        return None
    if row["status"] in ("completed", "stopped"):
        raise ReplayStateConflictError(f"нельзя возобновить прогон в статусе {row['status']!r}")
    values: dict[str, Any] = {
        "status": "running",
        "updated_at": _utcnow(),
    }
    if row["started_at"] is None:
        values["started_at"] = values["updated_at"]
    if speed is not None:
        if not (worker_replay.MIN_SPEED <= float(speed) <= worker_replay.MAX_SPEED):
            raise worker_replay.ReplayValidationError(
                f"скорость должна быть в диапазоне {worker_replay.MIN_SPEED}..{worker_replay.MAX_SPEED}"
            )
        values["speed"] = float(speed)
    conn.execute(
        update(schema.replay_runs).where(schema.replay_runs.c.id == run_id).values(**values)
    )
    return get_run(conn, run_id=run_id)

def step_run(conn: Connection, *, run_id: int, count: int = 1) -> dict[str, Any] | None:
    if count < 1 or count > MAX_STEP_COUNT:
        raise worker_replay.ReplayValidationError(f"count должен быть в диапазоне 1..{MAX_STEP_COUNT}")
    row = _lock_run_row(conn, run_id)
    if row is None:
        return None
    if row["status"] in ("completed", "stopped"):
        raise ReplayStateConflictError(f"нельзя выполнить шаг для прогона в статусе {row['status']!r}")

    now = _utcnow()
    cur_pending = int(row["pending_steps"] or 0)
    new_pending = count if row["status"] == "running" else min(cur_pending + count, MAX_STEP_COUNT * 5)
    conn.execute(
        update(schema.replay_runs)
        .where(schema.replay_runs.c.id == run_id)
        .values(
            status="paused",
            pending_steps=new_pending,
            updated_at=now,
        )
    )
    return get_run(conn, run_id=run_id)

def stop_run(conn: Connection, *, run_id: int) -> dict[str, Any] | None:
    row = _lock_run_row(conn, run_id)
    if row is None:
        return None
    now = _utcnow()
    if row["status"] != "completed":
        conn.execute(
            update(schema.replay_runs)
            .where(schema.replay_runs.c.id == run_id)
            .values(
                status="stopped",
                pending_steps=0,
                finished_at=row["finished_at"] or now,
                updated_at=now,
            )
        )
    return get_run(conn, run_id=run_id)

def delete_run(conn: Connection, *, run_id: int) -> bool:
    res = conn.execute(delete(schema.replay_runs).where(schema.replay_runs.c.id == run_id))
    return bool(res.rowcount)
