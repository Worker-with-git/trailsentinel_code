from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Sequence

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection, Engine

from .. import T0
from ..labels import RULES_VERSION, actors, training
from ..store import schema
from .cloudtrail import LOCK_KEY, iso

LABEL_COLUMNS = ("phase", "actor_class", "error_class", "run_session_id", "human_task_id", "is_training",
                 "exclude_reason", "labels_version")
FETCH_ROWS = 5000

def load_tasks(conn: Connection) -> list[training.Task]:
    t = schema.human_tasks
    q = (select(t.c.task_id, t.c.window_start, t.c.window_end, t.c.window_complete)
         .where(t.c.window_start.is_not(None), t.c.window_end.is_not(None))
         .order_by(t.c.window_start, t.c.task_id))
    return [training.Task(r.task_id, actors.HumanWindow(r.window_start, r.window_end, bool(r.window_complete)))
            for r in conn.execute(q)]

def load_runs(conn: Connection) -> dict[str, training.Run]:
    r = schema.generator_runs
    return {row.role_session_name: training.Run(row.session_id, row.trigger)
            for row in conn.execute(select(r.c.role_session_name, r.c.session_id, r.c.trigger))}

def label_row(labels: training.EventLabels) -> tuple:
    return (labels.phase, labels.actor_class, labels.error_class, labels.run_session_id,
            labels.human_task_id, labels.is_training, labels.exclude_reason, RULES_VERSION)

def _write(conn: Connection, changed: list[tuple]) -> None:
    conn.execute(text(
        "CREATE TEMP TABLE IF NOT EXISTS tmp_labels (dataset text, event_id text, phase text, "
        "actor_class text, error_class text, run_session_id text, human_task_id text, "
        "is_training boolean, exclude_reason text, labels_version integer) ON COMMIT DELETE ROWS"))
    cols = ", ".join(("dataset", "event_id") + LABEL_COLUMNS)
    with conn.connection.driver_connection.cursor() as cur:
        with cur.copy(f"COPY tmp_labels ({cols}) FROM STDIN") as copy:
            for row in changed:
                copy.write_row(row)
        sets = ", ".join(f"{c} = t.{c}" for c in LABEL_COLUMNS)
        cur.execute(f"UPDATE events e SET {sets} FROM tmp_labels t "
                    "WHERE e.dataset = t.dataset AND e.event_id = t.event_id")

def write_meta(conn: Connection, values: dict) -> None:
    m = schema.meta
    for key, value in values.items():
        stmt = pg_insert(m).values(key=key, value=value)
        conn.execute(stmt.on_conflict_do_update(
            index_elements=[m.c.key], set_={"value": stmt.excluded.value, "updated_at": func.now()},
            where=m.c.value.is_distinct_from(stmt.excluded.value)))

def label_queries(datasets: Sequence[str] | None) -> list[tuple]:
    e = schema.events
    cols = [e.c[c] for c in LABEL_COLUMNS]
    own = schema.DATASET_OWN
    q_own = select(e.c.dataset, e.c.event_id, e.c.raw, *cols).where(e.c.dataset == own)
    q_ext = (select(e.c.dataset, e.c.event_id, e.c.raw["errorCode"].astext.label("error_code"), *cols)
             .where(e.c.dataset != own))
    if datasets is None:
        return [(q_own, True), (q_ext, False)]
    wanted = set(datasets)
    out = [(q_own, True)] if own in wanted else []
    if wanted - {own}:
        out.append((q_ext.where(e.c.dataset.in_(sorted(wanted - {own}))), False))
    return out

def relabel(engine: Engine, datasets: Sequence[str] | None = None) -> dict:
    started = datetime.now(timezone.utc)
    classes, reasons, error_classes, per_dataset = Counter(), Counter(), Counter(), Counter()
    total = training_n = 0
    changed: list[tuple] = []
    with engine.connect() as conn:
        got = conn.execute(select(func.pg_try_advisory_lock(func.hashtext(LOCK_KEY)))).scalar_one()
        conn.commit()
        if not got:
            return {"status": "skipped", "reason": "busy", "started_at": iso(started)}
        try:
            with conn.begin():
                tasks, runs = load_tasks(conn), load_runs(conn)
                for q, own in label_queries(datasets):
                    for row in conn.execute(q, execution_options={"yield_per": FETCH_ROWS}):
                        labels = (training.label_event(row.raw, T0, tasks, runs, row.dataset) if own
                                  else training.label_external(row.error_code))
                        new = label_row(labels)
                        if new != tuple(row[3:]):
                            changed.append((row.dataset, row.event_id) + new)
                        total += 1
                        per_dataset[row.dataset] += 1
                        training_n += labels.is_training
                        classes[f"{labels.phase or '-'}/{labels.actor_class}"] += 1
                        reasons[labels.exclude_reason or "-"] += 1
                        if labels.error_class:
                            error_classes[labels.error_class] += 1
                if changed:
                    _write(conn, changed)
                write_meta(conn, {"t0": iso(T0), "labels_version": RULES_VERSION})
        finally:
            conn.execute(select(func.pg_advisory_unlock(func.hashtext(LOCK_KEY))))
            conn.commit()
    reasons.pop("-", None)
    return {
        "status": "ok",
        "started_at": iso(started),
        "finished_at": iso(datetime.now(timezone.utc)),
        "labels_version": RULES_VERSION,
        "t0": iso(T0),
        "datasets": dict(sorted(per_dataset.items())),
        "events": total,
        "changed": len(changed),
        "training": training_n,
        "classes": dict(sorted(classes.items())),
        "exclude_reasons": dict(sorted(reasons.items())),
        "error_classes": dict(sorted(error_classes.items())),
        "unknown": sum(n for k, n in classes.items() if k.endswith("/unknown")),
        "no_run_journal": reasons.get(training.REASON_NO_JOURNAL, 0),
    }
