from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from sqlalchemy import and_, case, func, select, update
from sqlalchemy.engine import Connection, Engine

from ..features import slices
from ..labels import actors
from ..store import schema
from .bundle import LoadedBundle
from .detector import DetectorError, SessionEvaluation, evaluate_session, events_fingerprint

__all__ = [
    "INEPT_FAMILY",
    "DEFAULT_RECOMMENDED_BATCH",
    "MIX_MODES",
    "DEFAULT_MIX_MODE",
    "MAX_BACKGROUND_LIMIT",
    "DEFAULT_BACKGROUND_LIMIT",
    "MIN_SPEED",
    "MAX_SPEED",
    "ReplayError",
    "ReplayNotFoundError",
    "ReplayValidationError",
    "ReplayTickResult",
    "extract_family",
    "load_batch_manifest",
    "list_replay_sources",
    "resolve_batch_sessions",
    "select_background_sessions",
    "mix_replay_sessions",
    "build_score_payload",
    "has_active_replay_runs",
    "process_replay_tick",
]

DATASET_SYNTHETIC = "synthetic"
INEPT_FAMILY = "inept-user"
DEFAULT_RECOMMENDED_BATCH = "s04-test-20261207"
MIX_MODES = ("interleaved", "chronological", "attacks_first")
DEFAULT_MIX_MODE = "interleaved"
DEFAULT_BACKGROUND_LIMIT = 20
MAX_BACKGROUND_LIMIT = 200
MIN_SPEED = 0.25
MAX_SPEED = 20.0

_BATCH_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SYNTHETIC_PATH_RE = re.compile(r"^synthetic/([A-Za-z0-9._-]+)/events\.json\.gz$")

class ReplayError(ValueError):
    pass

class ReplayNotFoundError(ReplayError):
    pass

class ReplayValidationError(ReplayError):
    pass

@dataclass
class ReplayTickResult:
    runs_touched: int = 0
    items_processed: int = 0
    items_scored: int = 0
    items_skipped: int = 0
    runs_completed: int = 0
    has_active_runs: bool = False
    errors: list[str] = field(default_factory=list)

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

def _iso(dt: datetime | None) -> str | None:
    return slices.iso(dt) if dt is not None else None

def extract_family(scenario_name: str | None) -> str | None:
    if not scenario_name:
        return None
    head = scenario_name.split("/", 1)[0].strip()
    return head or None

def _validate_batch_name(batch_name: str) -> str:
    cleaned = batch_name.strip()
    if not cleaned or ".." in cleaned or not _BATCH_NAME_RE.match(cleaned):
        raise ReplayValidationError(f"некорректное имя партии synthetic: {batch_name!r}")
    return cleaned

def load_batch_manifest(data_dir: Path, batch_name: str) -> dict[str, dict[str, Any]] | None:
    cleaned = _validate_batch_name(batch_name)
    manifest_path = data_dir / "synthetic" / cleaned / "manifest.json"
    if not manifest_path.is_file():
        return None
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict) or not isinstance(raw.get("scenarios"), list):
        return None

    by_event: dict[str, dict[str, Any]] = {}
    for sc in raw["scenarios"]:
        if not isinstance(sc, dict):
            continue
        sc_id = str(sc.get("id") or "").strip() or None
        family = str(sc.get("family") or "").strip() or extract_family(sc_id)
        mode = str(sc.get("mode") or "").strip() or None
        malicious = sc.get("malicious")
        has_malicious = isinstance(malicious, list) and len(malicious) > 0
        is_attack = bool(has_malicious and family != INEPT_FAMILY)
        meta = {
            "scenario_name": sc_id,
            "family": family,
            "mode": mode,
            "is_attack": is_attack,
        }
        for eid in sc.get("events") or ():
            if isinstance(eid, str) and eid:
                by_event[eid] = meta
    return by_event

def _load_batch_session_rows(conn: Connection, source_batch: str) -> list[dict[str, Any]]:
    cleaned = _validate_batch_name(source_batch)
    expected_path = f"synthetic/{cleaned}/events.json.gz"

    f = schema.ingest_files
    file_row = conn.execute(
        select(f.c.id, f.c.path, f.c.records, f.c.event_time_min, f.c.event_time_max)
        .where(f.c.source == DATASET_SYNTHETIC, f.c.path == expected_path, f.c.status == "ok")
    ).mappings().first()
    if file_row is None:
        raise ReplayNotFoundError(f"партия synthetic {cleaned!r} не найдена в БД")

    es = schema.event_sources
    e = schema.events
    s = schema.sessions

    ev_rows = conn.execute(
        select(e.c.session_id, e.c.event_id)
        .select_from(
            es.join(
                e,
                and_(e.c.dataset == es.c.dataset, e.c.event_id == es.c.event_id),
            )
        )
        .where(
            es.c.file_id == file_row["id"],
            es.c.dataset == DATASET_SYNTHETIC,
            e.c.session_id.is_not(None),
        )
    ).all()
    if not ev_rows:
        return []

    eids_by_session: dict[str, list[str]] = defaultdict(list)
    for row in ev_rows:
        eids_by_session[str(row.session_id)].append(str(row.event_id))

    srows = conn.execute(
        select(
            s.c.session_id,
            s.c.dataset,
            s.c.actor_key,
            s.c.started_at,
            s.c.ended_at,
            s.c.events,
            s.c.first_event_id,
        )
        .where(s.c.dataset == DATASET_SYNTHETIC, s.c.session_id.in_(list(eids_by_session.keys())))
        .order_by(s.c.started_at.asc(), s.c.session_id.asc())
    ).mappings().all()

    out: list[dict[str, Any]] = []
    for r in srows:
        sid = str(r["session_id"])
        out.append(
            {
                "session_id": sid,
                "dataset": str(r["dataset"]),
                "actor_key": str(r["actor_key"]),
                "started_at": r["started_at"],
                "ended_at": r["ended_at"],
                "events": int(r["events"]),
                "first_event_id": r["first_event_id"],
                "event_ids": eids_by_session.get(sid, []),
            }
        )
    return out

def resolve_batch_sessions(
    conn: Connection,
    data_dir: Path,
    source_batch: str,
    *,
    families: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    cleaned = _validate_batch_name(source_batch)
    raw_sessions = _load_batch_session_rows(conn, cleaned)
    if not raw_sessions:
        raise ReplayValidationError(f"в партии synthetic {cleaned!r} нет сессий для воспроизведения")

    manifest_by_event = load_batch_manifest(data_dir, cleaned)
    allowed_families = {f.strip() for f in (families or ()) if f and f.strip()}

    resolved: list[dict[str, Any]] = []
    for row in raw_sessions:
        meta: dict[str, Any] | None = None
        if manifest_by_event is not None:
            for eid in row["event_ids"]:
                meta = manifest_by_event.get(eid)
                if meta is not None:
                    break
            if meta is None and row["first_event_id"]:
                meta = manifest_by_event.get(str(row["first_event_id"]))

        if meta is not None:
            scenario_name = meta["scenario_name"]
            family = meta["family"]
            is_attack = bool(meta["is_attack"])
        else:
            scenario_name = f"{cleaned}/{row['session_id'][:8]}"
            family = cleaned
            is_attack = True

        if allowed_families and family not in allowed_families:
            continue

        resolved.append(
            {
                "session_id": row["session_id"],
                "dataset": DATASET_SYNTHETIC,
                "actor_key": row["actor_key"],
                "started_at": row["started_at"],
                "ended_at": row["ended_at"],
                "events": row["events"],
                "is_attack": is_attack,
                "scenario_name": scenario_name,
                "family": family,
            }
        )

    if allowed_families and not resolved:
        raise ReplayValidationError(
            f"в партии {cleaned!r} не найдено сессий для семейств: {', '.join(sorted(allowed_families))}"
        )
    return resolved

def select_background_sessions(
    conn: Connection,
    limit: int,
    *,
    bundle_sha256: str | None = None,
) -> list[dict[str, Any]]:
    lim = max(0, min(int(limit), MAX_BACKGROUND_LIMIT))
    if lim == 0:
        return []

    s = schema.sessions
    sc = schema.session_scores

    if bundle_sha256:
        join_cond = and_(sc.c.session_id == s.c.session_id, sc.c.bundle_sha256 == bundle_sha256)
        stmt = (
            select(
                s.c.session_id,
                s.c.dataset,
                s.c.actor_key,
                s.c.started_at,
                s.c.ended_at,
                s.c.events,
            )
            .select_from(s.outerjoin(sc, join_cond))
            .where(
                s.c.dataset == schema.DATASET_OWN,
                s.c.events > 0,
                (sc.c.skipped_empty.is_(None)) | (sc.c.skipped_empty.is_(False)),
            )
            .order_by(s.c.started_at.desc(), s.c.session_id.desc())
            .limit(lim)
        )
    else:
        stmt = (
            select(
                s.c.session_id,
                s.c.dataset,
                s.c.actor_key,
                s.c.started_at,
                s.c.ended_at,
                s.c.events,
            )
            .where(s.c.dataset == schema.DATASET_OWN, s.c.events > 0)
            .order_by(s.c.started_at.desc(), s.c.session_id.desc())
            .limit(lim)
        )

    rows = conn.execute(stmt).mappings().all()
    rows_asc = list(reversed(rows))
    return [
        {
            "session_id": str(r["session_id"]),
            "dataset": schema.DATASET_OWN,
            "actor_key": str(r["actor_key"]),
            "started_at": r["started_at"],
            "ended_at": r["ended_at"],
            "events": int(r["events"]),
            "is_attack": False,
            "scenario_name": None,
            "family": None,
        }
        for r in rows_asc
    ]

def mix_replay_sessions(
    synthetic_items: Sequence[dict[str, Any]],
    background_items: Sequence[dict[str, Any]],
    *,
    mix_mode: str = DEFAULT_MIX_MODE,
) -> list[dict[str, Any]]:
    if mix_mode not in MIX_MODES:
        raise ReplayValidationError(
            f"неизвестный режим перемешивания {mix_mode!r}; разрешены: {', '.join(MIX_MODES)}"
        )

    syn = sorted(synthetic_items, key=lambda x: (x["started_at"], x["session_id"]))
    bg = sorted(background_items, key=lambda x: (x["started_at"], x["session_id"]))

    if not syn:
        return list(bg)
    if not bg:
        return list(syn)

    if mix_mode == "chronological":
        return sorted([*syn, *bg], key=lambda x: (x["started_at"], x["session_id"]))
    if mix_mode == "attacks_first":
        return [*syn, *bg]

    lead = 2 if len(bg) >= len(syn) + 2 else 1
    out: list[dict[str, Any]] = list(bg[:lead])
    bg_rest = bg[lead:]

    n_bg = len(bg_rest)
    n_syn = len(syn)
    i_bg = 0
    i_syn = 0
    while i_bg < n_bg and i_syn < n_syn:
        lhs = (2 * i_bg + 1) * n_syn
        rhs = (2 * i_syn + 1) * n_bg
        if rhs <= lhs:
            out.append(syn[i_syn])
            i_syn += 1
        else:
            out.append(bg_rest[i_bg])
            i_bg += 1
    if i_syn < n_syn:
        out.extend(syn[i_syn:])
    if i_bg < n_bg:
        out.extend(bg_rest[i_bg:])
    return out

def list_replay_sources(
    conn: Connection,
    data_dir: Path,
    *,
    bundle_sha256: str | None = None,
) -> dict[str, Any]:
    f = schema.ingest_files
    file_rows = conn.execute(
        select(f.c.id, f.c.path, f.c.records, f.c.event_time_min, f.c.event_time_max)
        .where(f.c.source == DATASET_SYNTHETIC, f.c.status == "ok")
        .order_by(f.c.path.asc())
    ).mappings().all()

    batches: list[dict[str, Any]] = []
    for fr in file_rows:
        m = _SYNTHETIC_PATH_RE.match(str(fr["path"]))
        if not m:
            continue
        batch_name = m.group(1)
        try:
            sessions = resolve_batch_sessions(conn, data_dir, batch_name)
        except ReplayError:
            continue
        manifest = load_batch_manifest(data_dir, batch_name)
        attacks = sum(1 for item in sessions if item["is_attack"])
        benign = len(sessions) - attacks
        families = sorted({item["family"] for item in sessions if item["family"]})
        attack_families = sorted({item["family"] for item in sessions if item["is_attack"] and item["family"]})
        batches.append(
            {
                "batch": batch_name,
                "sessions_count": len(sessions),
                "events_count": int(fr["records"] or sum(item["events"] for item in sessions)),
                "attacks_count": attacks,
                "benign_count": benign,
                "families": families,
                "attack_families": attack_families,
                "has_manifest": manifest is not None,
                "time_min": _iso(fr["event_time_min"]),
                "time_max": _iso(fr["event_time_max"]),
                "recommended": batch_name == DEFAULT_RECOMMENDED_BATCH,
            }
        )

    if batches and not any(b["recommended"] for b in batches):
        batches[0]["recommended"] = True
    batches.sort(key=lambda b: (not b["recommended"], b["batch"]))

    s = schema.sessions
    sc = schema.session_scores
    own_total = int(
        conn.execute(
            select(func.count()).select_from(s).where(s.c.dataset == schema.DATASET_OWN, s.c.events > 0)
        ).scalar_one()
    )
    if bundle_sha256:
        own_non_empty = int(
            conn.execute(
                select(func.count())
                .select_from(
                    s.outerjoin(
                        sc,
                        and_(sc.c.session_id == s.c.session_id, sc.c.bundle_sha256 == bundle_sha256),
                    )
                )
                .where(
                    s.c.dataset == schema.DATASET_OWN,
                    s.c.events > 0,
                    (sc.c.skipped_empty.is_(None)) | (sc.c.skipped_empty.is_(False)),
                )
            ).scalar_one()
        )
    else:
        own_non_empty = own_total

    return {
        "batches": batches,
        "background": {
            "dataset": schema.DATASET_OWN,
            "total_sessions": own_total,
            "available_non_empty_sessions": own_non_empty,
            "default_limit": DEFAULT_BACKGROUND_LIMIT,
            "max_limit": MAX_BACKGROUND_LIMIT,
        },
        "mix_modes": list(MIX_MODES),
        "default_mix_mode": DEFAULT_MIX_MODE,
        "speed_range": {"min": MIN_SPEED, "max": MAX_SPEED, "default": 1.0},
    }

def build_score_payload(
    evaluation: SessionEvaluation,
    *,
    bundle_sha256: str,
    dataset: str,
    scored_at: datetime,
) -> dict[str, Any]:
    return {
        "bundle_sha256": bundle_sha256,
        "dataset": dataset,
        "event_count": evaluation.event_count,
        "filtered_event_count": evaluation.filtered_event_count,
        "skipped_empty": evaluation.skipped_empty,
        "events_fingerprint": evaluation.events_fingerprint,
        "scored_at": _iso(scored_at),
        "lstm_mean": evaluation.lstm_mean,
        "lstm_max": evaluation.lstm_max,
        "lstm_thr_01": evaluation.lstm_thr_01,
        "lstm_thr_005": evaluation.lstm_thr_005,
        "lstm_alert_01": evaluation.lstm_alert_01,
        "lstm_alert_005": evaluation.lstm_alert_005,
        "markov_mean": evaluation.markov_mean,
        "markov_max": evaluation.markov_max,
        "markov_thr_01": evaluation.markov_thr_01,
        "markov_thr_005": evaluation.markov_thr_005,
        "markov_alert_01": evaluation.markov_alert_01,
        "markov_alert_005": evaluation.markov_alert_005,
        "r1_count": evaluation.r1_count,
        "r2_count": evaluation.r2_count,
        "r3_count": evaluation.r3_count,
        "r1_alert": evaluation.r1_alert,
        "r2_alert": evaluation.r2_alert,
        "r3_alert": evaluation.r3_alert,
        "priority": evaluation.priority,
        "priority_reason": evaluation.priority_reason,
        "threshold_tier": evaluation.threshold_tier,
        "signature_hash": evaluation.signature_hash,
        "signature_summary": evaluation.signature_summary,
        "windows": evaluation.windows_json,
        "rules_detail": evaluation.rules_detail_json,
    }

def has_active_replay_runs(engine: Engine) -> bool:
    rr = schema.replay_runs
    with engine.connect() as conn:
        row = conn.execute(
            select(rr.c.id)
            .where(
                (rr.c.status == "running")
                | (and_(rr.c.status.in_(("pending", "paused")), rr.c.pending_steps > 0))
            )
            .limit(1)
        ).first()
    return row is not None

def _load_events_for_replay(
    conn: Connection,
    items: Sequence[dict[str, Any]],
) -> dict[tuple[str, str], list[tuple[int, str, str, dict[str, Any]]]]:
    by_ds: dict[str, list[str]] = defaultdict(list)
    for it in items:
        by_ds[str(it["dataset"])].append(str(it["session_id"]))

    e = schema.events
    out: dict[tuple[str, str], list[tuple[int, str, str, dict[str, Any]]]] = defaultdict(list)
    for ds, sids in by_ds.items():
        rows = conn.execute(
            select(e.c.dataset, e.c.session_id, e.c.seq, e.c.event_id, e.c.raw_sha256, e.c.raw)
            .where(e.c.dataset == ds, e.c.session_id.in_(sids))
            .order_by(e.c.session_id.asc(), e.c.seq.asc(), e.c.event_id.asc())
        ).all()
        for r in rows:
            seq = 0 if r.seq is None else int(r.seq)
            out[(str(r.dataset), str(r.session_id))].append((seq, str(r.event_id), str(r.raw_sha256), r.raw))
    return out

def _load_human_windows_for_replay(conn: Connection, task_ids: Sequence[str]) -> dict[str, actors.HumanWindow]:
    unique = sorted({t for t in task_ids if t})
    if not unique:
        return {}
    ht = schema.human_tasks
    rows = conn.execute(
        select(ht.c.task_id, ht.c.window_start, ht.c.window_end, ht.c.window_complete)
        .where(
            ht.c.task_id.in_(unique),
            ht.c.window_start.is_not(None),
            ht.c.window_end.is_not(None),
        )
    ).all()
    return {
        str(r.task_id): actors.HumanWindow(r.window_start, r.window_end, bool(r.window_complete))
        for r in rows
    }

def process_replay_tick(
    engine: Engine,
    bundle: LoadedBundle,
    *,
    max_items_per_run: int | None = None,
) -> ReplayTickResult:
    rr = schema.replay_runs
    ri = schema.replay_items
    s = schema.sessions

    tick = ReplayTickResult()

    with engine.connect() as conn:
        active_runs = conn.execute(
            select(rr)
            .where(
                (rr.c.status == "running")
                | (and_(rr.c.status.in_(("pending", "paused")), rr.c.pending_steps > 0))
            )
            .order_by(rr.c.id.asc())
        ).mappings().all()

    if not active_runs:
        return tick

    for run in active_runs:
        run_id = int(run["id"])
        run_status = str(run["status"])
        pending_steps = int(run["pending_steps"] or 0)
        speed = float(run["speed"] or 1.0)

        if run_status == "running":
            take = max(1, int(round(speed)))
            if pending_steps > 0:
                take = max(take, pending_steps)
        else:
            take = pending_steps
        if max_items_per_run is not None:
            take = min(take, max(1, int(max_items_per_run)))
        if take <= 0:
            continue

        with engine.connect() as conn:
            pending_items = conn.execute(
                select(
                    ri.c.id,
                    ri.c.seq_no,
                    ri.c.session_id,
                    ri.c.dataset,
                    s.c.actor_key,
                    s.c.human_task_id,
                )
                .select_from(ri.join(s, s.c.session_id == ri.c.session_id))
                .where(ri.c.run_id == run_id, ri.c.status == "pending")
                .order_by(ri.c.seq_no.asc())
                .limit(take)
            ).mappings().all()

            if not pending_items:
                events_by_key = {}
                human_windows = {}
            else:
                events_by_key = _load_events_for_replay(conn, pending_items)
                task_ids = [str(it["human_task_id"]) for it in pending_items if it["human_task_id"]]
                human_windows = _load_human_windows_for_replay(conn, task_ids)

        evaluated: list[tuple[int, str, SessionEvaluation, datetime]] = []
        run_error: str | None = None
        for it in pending_items:
            ds = str(it["dataset"])
            sid = str(it["session_id"])
            ev_rows = events_by_key.get((ds, sid), [])
            hwin = human_windows.get(str(it["human_task_id"])) if it["human_task_id"] else None
            fp = events_fingerprint([(seq, eid, sha) for seq, eid, sha, _ in ev_rows], hwin)
            raw_events = [raw for _, _, _, raw in ev_rows]
            try:
                ev = evaluate_session(
                    bundle,
                    actor_key=str(it["actor_key"]),
                    raw_events=raw_events,
                    events_fp=fp,
                    human_window=hwin,
                )
            except DetectorError as exc:
                run_error = f"ошибка оценки сессии {sid}: {exc}"
                break
            evaluated.append((int(it["id"]), ds, ev, _utcnow()))

        now = _utcnow()
        with engine.begin() as conn:
            locked_run = conn.execute(
                select(rr).where(rr.c.id == run_id).with_for_update()
            ).mappings().first()
            if locked_run is None:
                continue
            cur_status = str(locked_run["status"])
            if cur_status in ("stopped", "completed"):
                continue

            if run_error is not None:
                conn.execute(
                    update(rr)
                    .where(rr.c.id == run_id)
                    .values(
                        status="stopped",
                        pending_steps=0,
                        error=run_error,
                        bundle_sha256=bundle.bundle_sha256,
                        finished_at=now,
                        updated_at=now,
                    )
                )
                tick.runs_touched += 1
                tick.errors.append(run_error)
                continue

            actually_processed = 0
            actually_scored = 0
            actually_skipped = 0
            for item_id, ds, ev, item_now in evaluated:
                item_status = "skipped" if ev.skipped_empty else "scored"
                payload = build_score_payload(
                    ev,
                    bundle_sha256=bundle.bundle_sha256,
                    dataset=ds,
                    scored_at=item_now,
                )
                upd = conn.execute(
                    update(ri)
                    .where(ri.c.id == item_id, ri.c.status == "pending")
                    .values(
                        status=item_status,
                        replayed_at=item_now,
                        priority=ev.priority,
                        threshold_tier=ev.threshold_tier,
                        score_json=payload,
                    )
                )
                if upd.rowcount:
                    actually_processed += 1
                    if item_status == "skipped":
                        actually_skipped += 1
                    else:
                        actually_scored += 1

            counts = conn.execute(
                select(
                    func.count().label("total"),
                    func.sum(case((ri.c.status != "pending", 1), else_=0)).label("processed"),
                    func.sum(case((ri.c.status == "pending", 1), else_=0)).label("remaining"),
                ).where(ri.c.run_id == run_id)
            ).mappings().one()

            total_cnt = int(counts["total"] or 0)
            processed_cnt = int(counts["processed"] or 0)
            remaining_cnt = int(counts["remaining"] or 0)

            cur_pending_steps = int(locked_run["pending_steps"] or 0)
            new_pending_steps = max(0, cur_pending_steps - actually_processed)
            new_status = cur_status
            finished_at = locked_run["finished_at"]
            started_at = locked_run["started_at"] or now

            if remaining_cnt == 0:
                new_status = "completed"
                new_pending_steps = 0
                finished_at = now
                tick.runs_completed += 1
            elif cur_status == "pending" and actually_processed > 0:
                new_status = "paused"

            conn.execute(
                update(rr)
                .where(rr.c.id == run_id)
                .values(
                    status=new_status,
                    total_sessions=total_cnt,
                    processed_sessions=processed_cnt,
                    pending_steps=new_pending_steps,
                    bundle_sha256=bundle.bundle_sha256,
                    error=None,
                    started_at=started_at,
                    finished_at=finished_at,
                    updated_at=now,
                )
            )
            tick.runs_touched += 1
            tick.items_processed += actually_processed
            tick.items_scored += actually_scored
            tick.items_skipped += actually_skipped

    tick.has_active_runs = has_active_replay_runs(engine)
    return tick
