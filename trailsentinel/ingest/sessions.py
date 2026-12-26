from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Sequence

from sqlalchemy import func, select, text
from sqlalchemy.engine import Connection, Engine

from .. import sessions as algo
from ..store import schema
from .cloudtrail import LOCK_KEY, iso
from .labels import write_meta

FETCH_ROWS = 5000
SESSION_COLUMNS = ("session_id", "dataset", "actor_key", "started_at", "ended_at", "events", "first_event_id",
                   "end_reason", "run_session_id", "human_task_id", "algorithm_version")
META_KEY = "sessions_algorithm_version"

def load_runs(conn: Connection) -> dict[str, str]:
    r = schema.generator_runs
    return {row.role_session_name: row.session_id
            for row in conn.execute(select(r.c.role_session_name, r.c.session_id))}

def load_items(conn: Connection, dataset: str) -> dict[str, list[algo.Item]]:
    e = schema.events
    q = (select(e.c.event_id, e.c.event_time, e.c.identity_type, e.c.identity_arn, e.c.invoked_by,
                e.c.principal_id, e.c.access_key_id, e.c.account_id, e.c.event_source, e.c.human_task_id)
         .where(e.c.dataset == dataset))
    by_key: dict[str, list[algo.Item]] = defaultdict(list)
    for row in conn.execute(q, execution_options={"yield_per": FETCH_ROWS}):
        key = algo.actor_key(identity_type=row.identity_type, arn=row.identity_arn, invoked_by=row.invoked_by,
                             principal_id=row.principal_id, access_key_id=row.access_key_id,
                             account_id=row.account_id, event_source=row.event_source)
        by_key[key].append(algo.Item(row.event_time, row.event_id, row.human_task_id))
    return by_key

def session_row(s: algo.Session) -> tuple:
    return (s.session_id, s.dataset, s.actor_key, s.started_at, s.ended_at, len(s.items), s.first_event_id,
            s.end_reason, s.run_session_id, s.human_task_id, algo.ALGORITHM_VERSION)

def summary(by_key: dict[str, list[algo.Item]], built: list[algo.Session]) -> dict:
    runs = Counter(s.run_session_id for s in built if s.run_session_id)
    tasks = Counter(s.human_task_id for s in built if s.human_task_id)
    return {
        "events": sum(len(s.items) for s in built),
        "keys": len(by_key),
        "sessions": len(built),
        "end_reasons": dict(sorted(Counter(s.end_reason for s in built).items())),
        "max_events": max((len(s.items) for s in built), default=0),
        "with_run": sum(runs.values()),
        "runs_split": sum(1 for n in runs.values() if n > 1),
        "with_task": sum(tasks.values()),
        "tasks_split": sum(1 for n in tasks.values() if n > 1),
        "task_conflicts": sum(s.task_conflict for s in built),
    }

def _write(conn: Connection, built: list[algo.Session], scope: Sequence[str] | None = None) -> dict:
    conn.execute(text("CREATE TEMP TABLE IF NOT EXISTS tmp_sessions (LIKE sessions INCLUDING DEFAULTS) "
                      "ON COMMIT DELETE ROWS"))
    conn.execute(text("CREATE TEMP TABLE IF NOT EXISTS tmp_event_sessions (dataset text, event_id text, "
                      "session_id text, seq integer) ON COMMIT DELETE ROWS"))
    cols = ", ".join(SESSION_COLUMNS)
    data_cols = SESSION_COLUMNS[1:]
    sets = ", ".join(f"{c} = t.{c}" for c in data_cols)
    old, new = (", ".join(f"{alias}.{c}" for c in data_cols) for alias in ("s", "t"))
    with conn.connection.driver_connection.cursor() as cur:
        with cur.copy(f"COPY tmp_sessions ({cols}) FROM STDIN") as copy:
            for s in built:
                copy.write_row(session_row(s))
        with cur.copy("COPY tmp_event_sessions (dataset, event_id, session_id, seq) FROM STDIN") as copy:
            for s in built:
                for seq, item in enumerate(s.items, 1):
                    copy.write_row((s.dataset, item.event_id, s.session_id, seq))
        cur.execute(f"INSERT INTO sessions ({cols}) SELECT {cols} FROM tmp_sessions t "
                    "WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = t.session_id)")
        inserted = cur.rowcount
        cur.execute(f"UPDATE sessions s SET {sets} FROM tmp_sessions t "
                    f"WHERE s.session_id = t.session_id AND ({old}) IS DISTINCT FROM ({new})")
        updated = cur.rowcount
        cur.execute("UPDATE events e SET session_id = t.session_id, seq = t.seq FROM tmp_event_sessions t "
                    "WHERE e.dataset = t.dataset AND e.event_id = t.event_id "
                    "AND (e.session_id, e.seq) IS DISTINCT FROM (t.session_id, t.seq)")
        events_changed = cur.rowcount
        gone = "NOT EXISTS (SELECT 1 FROM tmp_sessions t WHERE t.session_id = s.session_id)"
        if scope is None:
            cur.execute(f"DELETE FROM sessions s WHERE {gone}")
        else:
            cur.execute(f"DELETE FROM sessions s WHERE s.dataset = ANY(%s) AND {gone}", (list(scope),))
        deleted = cur.rowcount
    return {"sessions_inserted": inserted, "sessions_updated": updated, "sessions_deleted": deleted,
            "events": events_changed}

def rebuild(engine: Engine, datasets: Sequence[str] | None = None) -> dict:
    started = datetime.now(timezone.utc)
    with engine.connect() as conn:
        got = conn.execute(select(func.pg_try_advisory_lock(func.hashtext(LOCK_KEY)))).scalar_one()
        conn.commit()
        if not got:
            return {"status": "skipped", "reason": "busy", "started_at": iso(started)}
        try:
            with conn.begin():
                runs = load_runs(conn)
                scope = None if datasets is None else sorted(set(datasets))
                names = scope if scope is not None else sorted(
                    conn.execute(select(schema.events.c.dataset).distinct()).scalars())
                built: list[algo.Session] = []
                per_dataset = {}
                for dataset in names:
                    by_key = load_items(conn, dataset)
                    sessions = algo.build(dataset, by_key, runs=runs if dataset == schema.DATASET_OWN else None)
                    built.extend(sessions)
                    per_dataset[dataset] = summary(by_key, sessions)
                changed = _write(conn, built, scope)
                write_meta(conn, {META_KEY: algo.ALGORITHM_VERSION})
        finally:
            conn.execute(select(func.pg_advisory_unlock(func.hashtext(LOCK_KEY))))
            conn.commit()
    return {
        "status": "ok",
        "started_at": iso(started),
        "finished_at": iso(datetime.now(timezone.utc)),
        "algorithm_version": algo.ALGORITHM_VERSION,
        "datasets": per_dataset,
        "changed": changed,
    }
