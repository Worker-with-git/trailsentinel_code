from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from sqlalchemy import bindparam, delete, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from .. import cloudtrail as ct
from .. import journals as jr
from ..labels import actors, human
from ..store import schema
from .cloudtrail import LOCK_KEY, _error_type, _registry, file_digest, iso

ROOTS = {"lambda": Path("raw/ops/manifests/generator"), "laptop": Path("laptop/manifests/generator")}
BOT_DIR = Path("raw/ops/human-sessions")
PLANS_DIR = Path("raw/ops/plans/human")
MARKER_PREFIX = "manifests/generator/"
BOT_PREFIX = "human-sessions/"

class DuplicateKey(ValueError):
    pass

class KeyMismatch(ValueError):
    pass

@dataclass
class Item:
    source: str
    kind: str
    path: Path
    rel: str
    origin: str | None = None
    key: str | None = None

@dataclass
class Stats:
    files: int = 0
    imported: int = 0
    unchanged: int = 0
    errors: int = 0
    records: int = 0

def _time(value) -> datetime | None:
    return actors.parse_time(value) if value else None

def _text(value) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)

def _bool(value) -> bool | None:
    return value if isinstance(value, bool) else None

def _int(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(value)

def _float(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)

def _plan_time(value) -> datetime | None:
    try:
        return _time(value) if isinstance(value, str) else None
    except ValueError:
        return None

def find_files(data_dir: Path) -> list[Item]:
    items: list[Item] = []
    for origin, rel_root in ROOTS.items():
        root = data_dir / rel_root
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.jsonl")):
            if "invocations" not in path.relative_to(root).parts:
                items.append(Item(f"generator-journal:{origin}", "journal", path,
                                  path.relative_to(data_dir).as_posix(), origin))
        invocations = root / "invocations"
        if invocations.is_dir():
            for path in sorted(invocations.rglob("*.json")):
                items.append(Item(f"generator-marker:{origin}", "marker", path,
                                  path.relative_to(data_dir).as_posix(), origin,
                                  MARKER_PREFIX + path.relative_to(root).as_posix()))
    bot = data_dir / BOT_DIR
    if bot.is_dir():
        for path in sorted(bot.rglob("*.json")):
            items.append(Item("human-sessions", "bot", path, path.relative_to(data_dir).as_posix(),
                              key=BOT_PREFIX + path.relative_to(bot).as_posix()))
    plans = data_dir / PLANS_DIR
    if plans.is_dir():
        for path in sorted(plans.glob("*.json")):
            items.append(Item("human-plans", "plan", path, path.relative_to(data_dir).as_posix()))
    return items

def parse_journal(item: Item) -> tuple[dict, list[dict]]:
    header, calls = jr.read_run_journal(item.path)
    sid = header["session_id"]
    run = {
        "session_id": sid, "origin": item.origin, "persona": header["persona"],
        "trigger": header["trigger"], "role_session_name": header["role_session_name"],
        "assume_role_request_id": _text(header.get("assume_role_request_id")),
        "scheduled_time": _time(header.get("scheduled_time")),
        "started_at": _time(header["started_at"]), "ended_at": _time(header.get("ended_at")),
        "calls": _int(header.get("calls")), "has_error": _bool(header.get("has_error")),
        "truncated": _bool(header.get("truncated")), "chains": header.get("chains"),
        "generator_version": _text(header.get("generator_version")),
        "generator_build": _text(header.get("generator_build")),
        "marker_key": _text(header.get("marker_key")), "raw": header,
    }
    rows = [{
        "session_id": sid, "call_no": n, "t": _time(c["t"]), "service": c["service"],
        "operation": c["operation"], "region": _text(c.get("region")), "step": _text(c.get("step")),
        "request_id": _text(c.get("request_id")) or None, "http_status": _int(c.get("http_status")),
        "error": _text(c.get("error")), "duration_ms": _int(c.get("duration_ms")),
        "retry_attempts": _int(c.get("retry_attempts")), "event_id": None, "raw": c,
    } for n, c in enumerate(calls, 1)]
    return run, rows

def parse_marker(item: Item) -> dict:
    data = jr.read_marker(item.path)
    if data.get("marker_key") is not None and data["marker_key"] != item.key:
        raise KeyMismatch(f"{item.rel}: marker_key не совпадает с путём")
    return {
        "origin": item.origin, "marker_key": item.key, "persona": data["persona"],
        "scheduled_time": _time(data.get("scheduled_time")),
        "received_at": _time(data.get("received_at")), "finished_at": _time(data.get("finished_at")),
        "status": _text(data.get("status")), "reason": _text(data.get("reason") or data.get("error")),
        "probability": _float(data.get("probability")), "session_id": _text(data.get("session_id")),
        "trigger": _text(data.get("trigger")), "generator_version": _text(data.get("generator_version")),
        "raw": data,
    }

def parse_bot_event(item: Item) -> dict:
    data = jr.read_bot_event(item.path)
    return {
        "object_key": item.key, "task_id": data["task_id"], "event": data["event"],
        "at": _time(data["at"]), "received_at": _time(data.get("received_at")),
        "card_id": _text(data.get("card_id")), "rare": _bool(data.get("rare")),
        "update_id": _int(data.get("update_id")), "bot_version": _text(data.get("bot_version")),
        "raw": data,
    }

def parse_plan(item: Item) -> dict:
    data = jr.read_plan(item.path)
    return {"week": data["week"], "plan_version": _int(data.get("plan_version")),
            "created_at": _time(data.get("created_at")), "bot_version": _text(data.get("bot_version")),
            "raw": data}

def _upsert(conn: Connection, table, row: dict, keys: tuple[str, ...]) -> None:
    stmt = pg_insert(table).values(**row)
    conn.execute(stmt.on_conflict_do_update(index_elements=[table.c[k] for k in keys],
                                            set_={k: stmt.excluded[k] for k in row if k not in keys}))

def _check_owner(conn: Connection, table, column, value, file_id: int, what: str) -> None:
    prev = conn.execute(select(table.c.file_id).where(column == value)).first()
    if prev is not None and prev.file_id not in (None, file_id):
        raise DuplicateKey(f"{what} {value} уже импортирован из другого файла")

def load_journal(conn: Connection, file_id: int, parsed: tuple[dict, list[dict]]) -> None:
    run, calls = parsed
    runs, calls_t = schema.generator_runs, schema.generator_calls
    _check_owner(conn, runs, runs.c.session_id, run["session_id"], file_id, "session_id")
    _upsert(conn, runs, {**run, "file_id": file_id}, ("session_id",))
    conn.execute(delete(calls_t).where(calls_t.c.session_id == run["session_id"]))
    if calls:
        conn.execute(insert(calls_t), calls)

def load_marker(conn: Connection, file_id: int, row: dict) -> None:
    _upsert(conn, schema.generator_invocations, {**row, "file_id": file_id}, ("origin", "marker_key"))

def load_bot_event(conn: Connection, file_id: int, row: dict) -> None:
    _upsert(conn, schema.human_task_events, {**row, "file_id": file_id}, ("object_key",))

def load_plan(conn: Connection, file_id: int, row: dict) -> None:
    t = schema.human_plans
    _check_owner(conn, t, t.c.week, row["week"], file_id, "неделя")
    _upsert(conn, t, {**row, "file_id": file_id}, ("week",))

PARSE = {"journal": parse_journal, "marker": parse_marker, "bot": parse_bot_event, "plan": parse_plan}
LOAD = {"journal": load_journal, "marker": load_marker, "bot": load_bot_event, "plan": load_plan}

def _upsert_file(conn: Connection, item: Item, size: int | None, sha: str | None, status: str,
                 error: str | None = None, records: int | None = None) -> int:
    t = schema.ingest_files
    values = {"source": item.source, "path": item.rel, "size": size if size is not None else -1,
              "sha256": sha or "", "status": status, "error": error, "records": records}
    stmt = pg_insert(t).values(**values)
    stmt = stmt.on_conflict_do_update(
        index_elements=[t.c.path],
        set_={**{k: stmt.excluded[k] for k in values if k != "path"}, "imported_at": func.now()},
    ).returning(t.c.id)
    return conn.execute(stmt).scalar_one()

def import_item(conn: Connection, item: Item, registry: dict[str, dict], stats: Stats,
                errors: list[dict]) -> None:
    stats.files += 1
    size = sha = None
    try:
        size, sha = file_digest(item.path)
        prev = registry.get(item.rel)
        if prev and prev["status"] == "ok" and prev["size"] == size and prev["sha256"] == sha:
            stats.unchanged += 1
            return
        parsed = PARSE[item.kind](item)
        records = len(parsed[1]) if item.kind == "journal" else 1
        with conn.begin():
            file_id = _upsert_file(conn, item, size, sha, "ok", records=records)
            LOAD[item.kind](conn, file_id, parsed)
    except (OSError, ValueError, KeyError, TypeError, SQLAlchemyError, psycopg.Error) as exc:
        kind = _error_type(exc)
        with conn.begin():
            file_id = _upsert_file(conn, item, size, sha, "error", kind)
        registry[item.rel] = {"path": item.rel, "id": file_id, "size": size, "sha256": sha,
                              "status": "error"}
        stats.errors += 1
        errors.append({"path": item.rel, "error": kind})
        return
    registry[item.rel] = {"path": item.rel, "id": file_id, "size": size, "sha256": sha, "status": "ok"}
    stats.imported += 1
    stats.records += records

def rebuild_human_tasks(conn: Connection) -> int:
    ev, plans, tasks = schema.human_task_events, schema.human_plans, schema.human_tasks
    with conn.begin():
        records = list(conn.execute(select(ev.c.raw).order_by(ev.c.object_key)).scalars())
        planned: dict[str, tuple[str, dict]] = {}
        for week, raw in conn.execute(select(plans.c.week, plans.c.raw).order_by(plans.c.week)):
            for task in raw.get("tasks") or []:
                if isinstance(task, dict) and isinstance(task.get("task_id"), str):
                    planned[task["task_id"]] = (week, task)
        rows = []
        for tw in human.task_windows(records):
            own = [r for r in records if r["task_id"] == tw.task_id]
            week, task = planned.get(tw.task_id, (None, {}))
            cards = sorted(actors.parse_time(r["at"]) for r in own if r["event"] == "card_sent")
            card_id = next((r["card_id"] for r in own if isinstance(r.get("card_id"), str)),
                           _text(task.get("card_id")))
            win = tw.window
            rows.append({
                "task_id": tw.task_id, "card_id": card_id, "planned": tw.task_id in planned,
                "week": week, "scheduled_start": _plan_time(task.get("start")),
                "minutes": _int(task.get("minutes")), "rare": tw.rare,
                "card_sent_at": cards[0] if cards else None,
                "started_at": _time(tw.started), "done_at": _time(tw.ended),
                "window_start": win.start if win else None, "window_end": win.end if win else None,
                "window_complete": win.complete if win else None, "outcome": tw.outcome,
            })
        conn.execute(delete(tasks))
        if rows:
            conn.execute(insert(tasks), rows)
    return len(rows)

def link_calls(conn: Connection) -> int:
    c, r, e = schema.generator_calls, schema.generator_runs, schema.events
    q = (select(c.c.session_id, c.c.call_no, c.c.service, c.c.operation,
                e.c.event_id, e.c.event_name_base, e.c.event_time)
         .select_from(c.join(r, r.c.session_id == c.c.session_id)
                      .join(e, (e.c.request_id == c.c.request_id)
                            & (e.c.role_session_name == r.c.role_session_name)
                            & (e.c.dataset == schema.DATASET_OWN)))
         .where(c.c.event_id.is_(None)))
    with conn.begin():
        best: dict[tuple[str, int], tuple] = {}
        for row in conn.execute(q):
            rank = (row.event_name_base != ct.expected_name(row.service, row.operation),
                    row.event_time, row.event_id)
            key = (row.session_id, row.call_no)
            if key not in best or rank < best[key]:
                best[key] = rank
        if best:
            conn.execute(update(c).where(c.c.session_id == bindparam("b_session"),
                                         c.c.call_no == bindparam("b_call"))
                         .values(event_id=bindparam("b_event")),
                         [{"b_session": s, "b_call": n, "b_event": rank[2]}
                          for (s, n), rank in best.items()])
    return len(best)

def _totals(conn: Connection) -> dict:
    runs, calls, inv = schema.generator_runs, schema.generator_calls, schema.generator_invocations
    joined = calls.join(runs, runs.c.session_id == calls.c.session_id)

    def by_origin(q) -> dict[str, int]:
        return {origin: n for origin, n in conn.execute(q)}

    def count(table) -> int:
        return conn.execute(select(func.count()).select_from(table)).scalar_one()

    return {
        "runs": by_origin(select(runs.c.origin, func.count()).group_by(runs.c.origin)),
        "calls": by_origin(select(runs.c.origin, func.count()).select_from(joined).group_by(runs.c.origin)),
        "calls_linked": by_origin(select(runs.c.origin, func.count()).select_from(joined)
                                  .where(calls.c.event_id.is_not(None)).group_by(runs.c.origin)),
        "invocations": by_origin(select(inv.c.origin, func.count()).group_by(inv.c.origin)),
        "human_task_events": count(schema.human_task_events),
        "human_tasks": count(schema.human_tasks),
        "human_plans": count(schema.human_plans),
    }

def import_journals(engine: Engine, data_dir: Path) -> dict:
    started = datetime.now(timezone.utc)
    items = find_files(data_dir)
    stats: dict[str, Stats] = {}
    errors: list[dict] = []
    with engine.connect() as conn:
        got = conn.execute(select(func.pg_try_advisory_lock(func.hashtext(LOCK_KEY)))).scalar_one()
        conn.commit()
        if not got:
            return {"status": "skipped", "reason": "busy", "started_at": iso(started)}
        try:
            registry = _registry(conn)
            conn.commit()
            for item in items:
                import_item(conn, item, registry, stats.setdefault(item.source, Stats()), errors)
            tasks = rebuild_human_tasks(conn)
            linked = link_calls(conn)
            totals = _totals(conn)
            conn.commit()
        finally:
            conn.execute(select(func.pg_advisory_unlock(func.hashtext(LOCK_KEY))))
            conn.commit()
    return {
        "status": "error" if errors else "ok",
        "started_at": iso(started),
        "finished_at": iso(datetime.now(timezone.utc)),
        "sources": {name: asdict(s) for name, s in sorted(stats.items())},
        "human_tasks": tasks,
        "linked_now": linked,
        "totals": totals,
        "errors": errors,
    }
