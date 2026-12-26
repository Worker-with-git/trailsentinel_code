from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from sqlalchemy import or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError

from .. import sessions as sessions_algo
from ..labels import RULES_VERSION
from ..store import db, schema
from . import cloudtrail, flaws, journals, labels, sessions, synthetic

WHAT = ("all", "own", "cloudtrail", "journals", "flaws", "labels", "sessions", "synthetic")
_IF_CHANGED_WHAT = frozenset({"all", "own", "cloudtrail", "journals"})

def datasets_to_recompute(what: str, report: dict) -> list[str] | None:
    if what in ("labels", "sessions"):
        return None
    if what == "flaws":
        return [schema.DATASET_FLAWS]
    if what == "synthetic":
        return [synthetic.DATASET]
    out = [schema.DATASET_OWN]
    part = report.get("flaws") or {}
    if what == "all" and (part.get("sources") or {}).get(flaws.SOURCE, {}).get("imported", 0) > 0:
        out.append(schema.DATASET_FLAWS)
    return out

def _has_ingest_changes(report: dict) -> bool:
    for part_name in ("cloudtrail", "journals", "flaws"):
        part = report.get(part_name)
        if not isinstance(part, dict):
            continue
        if part.get("status") == "error":
            return True
        if int(part.get("linked_now") or 0) > 0:
            return True
        sources = part.get("sources")
        if isinstance(sources, dict):
            for st in sources.values():
                if isinstance(st, dict) and (int(st.get("imported") or 0) > 0 or int(st.get("errors") or 0) > 0):
                    return True
    return False

def _datasets_need_recompute(engine: Engine, datasets: Sequence[str] | None) -> bool:
    e = schema.events
    s = schema.sessions
    m = schema.meta
    with engine.connect() as conn:
        try:
            meta_rows = dict(conn.execute(select(m.c.key, m.c.value)).all())
            if meta_rows.get("labels_version") != RULES_VERSION:
                return True
            if meta_rows.get("sessions_algorithm_version") != sessions_algo.ALGORITHM_VERSION:
                return True
            ev_q = select(e.c.event_id).where(
                or_(
                    e.c.is_training.is_(None),
                    e.c.labels_version.is_distinct_from(RULES_VERSION),
                    e.c.session_id.is_(None),
                )
            )
            sess_q = select(s.c.session_id).where(
                s.c.algorithm_version.is_distinct_from(sessions_algo.ALGORITHM_VERSION)
            )
            if datasets is not None:
                ev_q = ev_q.where(e.c.dataset.in_(list(datasets)))
                sess_q = sess_q.where(s.c.dataset.in_(list(datasets)))
            if conn.execute(ev_q.limit(1)).first() is not None:
                return True
            if conn.execute(sess_q.limit(1)).first() is not None:
                return True
            return False
        finally:
            conn.rollback()

def run_import(
    what: str,
    data_dir: Path | str,
    *,
    remove: str | None = None,
    if_changed: bool = False,
    engine: Engine | None = None,
) -> tuple[int, dict]:
    own_engine = engine is None
    if own_engine:
        try:
            engine = db.make_engine()
        except RuntimeError as exc:
            return 1, {"status": "error", "error": str(exc)}
    assert engine is not None
    try:
        report: dict = {"what": what}
        if if_changed:
            report["if_changed"] = True
        if what in ("all", "own", "cloudtrail"):
            report["cloudtrail"] = cloudtrail.import_cloudtrail(engine, data_dir)
        if what in ("all", "own", "journals"):
            report["journals"] = journals.import_journals(engine, data_dir)
        if what in ("all", "flaws"):
            report["flaws"] = flaws.import_flaws(engine, data_dir)
        if what == "synthetic":
            report["synthetic"] = (
                synthetic.remove_batch(engine, remove) if remove
                else synthetic.import_synthetic(engine, data_dir)
            )
        datasets = datasets_to_recompute(what, report)
        skip_recompute = (
            if_changed
            and what in _IF_CHANGED_WHAT
            and not _has_ingest_changes(report)
            and not _datasets_need_recompute(engine, datasets)
        )
        if skip_recompute:
            if what != "sessions":
                report["labels"] = {"status": "skipped", "reason": "no_changes"}
            report["sessions"] = {"status": "skipped", "reason": "no_changes"}
        else:
            if what != "sessions":
                report["labels"] = labels.relabel(engine, datasets)
            report["sessions"] = sessions.rebuild(engine, datasets)
        if what == "synthetic" and report["synthetic"]["status"] != "skipped":
            with engine.connect() as conn:
                report["check"] = synthetic.check_batches(conn, data_dir)
                conn.rollback()
    except OperationalError as exc:
        return 1, {"status": "error", "error": type(exc.orig or exc).__name__}
    finally:
        if own_engine:
            engine.dispose()
    statuses = {part["status"] for key, part in report.items() if isinstance(part, dict)}
    report["status"] = "error" if "error" in statuses else ("skipped" if statuses == {"skipped"} else "ok")
    return (1 if report["status"] == "error" else 0), report

def main(args: argparse.Namespace) -> int:
    code, report = run_import(
        args.what,
        args.data_dir,
        remove=getattr(args, "remove", None),
        if_changed=bool(getattr(args, "if_changed", False)),
    )
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return code
