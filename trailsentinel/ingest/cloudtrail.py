from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import psycopg
from psycopg.types.json import Jsonb
from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from .. import cloudtrail as ct
from ..labels import actors
from ..store import schema

DATASET = schema.DATASET_OWN
TRAIL_SOURCE = "trail-s3"
TRAIL_DIR = Path("raw/trail-s3")
TRAIL_INDEX = Path("sync/index/trail.json")
EH_DIR = Path("raw/event-history")
LOCK_KEY = "trailsentinel-import"

EVENT_COLUMNS = (
    "dataset", "event_id", "event_time", "event_source", "event_name", "event_name_base",
    "aws_region", "event_category", "event_type", "read_only", "management_event",
    "identity_type", "identity_arn", "principal_id", "account_id", "role_name",
    "role_session_name", "access_key_id", "session_issuer_arn", "invoked_by",
    "source_ip", "user_agent", "error_code", "error_message", "request_id",
    "recipient_account_id", "shared_event_id", "request_parameters", "response_elements",
    "resources", "raw", "raw_sha256",
)
JSON_COLUMNS = frozenset({"request_parameters", "response_elements", "resources", "raw"})
SOURCE_COLUMNS = ("dataset", "event_id", "file_id", "source", "run_id", "content_sha256")
REQUIRED = ("eventID", "eventTime", "eventSource", "eventName")

class ManifestError(ValueError):
    pass

class ContentMismatch(ValueError):
    pass

@dataclass
class FileItem:
    source: str
    path: Path
    rel: str
    run_id: str | None = None
    manifest: dict | None = None
    last_modified: str | None = None
    dataset: str = DATASET
    reader: Callable[[Path], list[dict]] | None = None

@dataclass
class SourceStats:
    files: int = 0
    imported: int = 0
    unchanged: int = 0
    errors: int = 0
    records: int = 0
    bad_records: int = 0
    new_events: int = 0
    new_sources: int = 0

def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _trail_index(data_dir: Path) -> dict[str, str | None]:
    try:
        objects = json.loads((data_dir / TRAIL_INDEX).read_text(encoding="utf-8")).get("objects") or {}
    except (FileNotFoundError, ValueError, AttributeError):
        return {}
    return {key: meta.get("last_modified") for key, meta in objects.items() if isinstance(meta, dict)}

def trail_files(data_dir: Path) -> list[FileItem]:
    root = data_dir / TRAIL_DIR
    logs = root / "AWSLogs"
    if not logs.is_dir():
        return []
    index = _trail_index(data_dir)
    items = []
    for path in sorted(logs.rglob("*.json.gz")):
        key = path.relative_to(root)
        if "CloudTrail" not in key.parts:
            continue
        items.append(FileItem(TRAIL_SOURCE, path, path.relative_to(data_dir).as_posix(),
                              last_modified=index.get(key.as_posix())))
    return items

def event_history_files(data_dir: Path) -> list[FileItem]:
    root = data_dir / EH_DIR
    if not root.is_dir():
        return []
    items = []
    for region_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        for run_dir in sorted(p for p in region_dir.iterdir() if p.is_dir()):
            if run_dir.name.endswith(".partial"):
                continue
            try:
                manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
                name = manifest["file"]
            except (OSError, ValueError, KeyError, TypeError):
                manifest, name = None, "events.jsonl.gz"
            path = run_dir / name
            items.append(FileItem(f"event-history:{region_dir.name}", path,
                                  path.relative_to(data_dir).as_posix(), run_id=run_dir.name,
                                  manifest=manifest))
    return items

def file_digest(path: Path) -> tuple[int, str]:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return size, h.hexdigest()

def read_records(item: FileItem) -> list[dict]:
    if item.reader is not None:
        return item.reader(item.path)
    if item.source == TRAIL_SOURCE:
        return ct.read_trail_file(item.path)
    if item.manifest is None:
        raise ManifestError(f"{item.rel}: нет manifest.json")
    records, digest = ct.read_event_history_file(item.path)
    expected = item.manifest.get("content_sha256")
    if expected and digest != expected:
        raise ContentMismatch(f"{item.rel}: sha256 содержимого не совпал с manifest.json")
    return records

def _bool(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None

def event_values(e: dict, sha: str, dataset: str = DATASET) -> dict:
    ui = e.get("userIdentity") or {}
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    return {
        "dataset": dataset,
        "event_id": e["eventID"],
        "event_time": actors.parse_time(e["eventTime"]),
        "event_source": e["eventSource"],
        "event_name": e["eventName"],
        "event_name_base": ct.event_name(e["eventName"]),
        "aws_region": e.get("awsRegion"),
        "event_category": e.get("eventCategory"),
        "event_type": e.get("eventType"),
        "read_only": _bool(e.get("readOnly")),
        "management_event": _bool(e.get("managementEvent")),
        "identity_type": ui.get("type"),
        "identity_arn": ui.get("arn"),
        "principal_id": ui.get("principalId"),
        "account_id": ui.get("accountId"),
        "role_name": actors.role_of(e) or None,
        "role_session_name": ct.session_name(e) or None,
        "access_key_id": ui.get("accessKeyId"),
        "session_issuer_arn": issuer.get("arn"),
        "invoked_by": ui.get("invokedBy"),
        "source_ip": e.get("sourceIPAddress"),
        "user_agent": e.get("userAgent"),
        "error_code": e.get("errorCode"),
        "error_message": e.get("errorMessage"),
        "request_id": e.get("requestID"),
        "recipient_account_id": e.get("recipientAccountId"),
        "shared_event_id": e.get("sharedEventID"),
        "request_parameters": e.get("requestParameters"),
        "response_elements": e.get("responseElements"),
        "resources": e.get("resources"),
        "raw": e,
        "raw_sha256": sha,
    }

def _copy_row(values: dict) -> tuple:
    return tuple(Jsonb(values[c]) if c in JSON_COLUMNS and values[c] is not None else values[c]
                 for c in EVENT_COLUMNS)

def prepare(records: list[dict], dataset: str = DATASET) -> tuple[list[dict], int]:
    rows, bad = [], 0
    for e in records:
        if not isinstance(e, dict) or any(not e.get(k) for k in REQUIRED):
            bad += 1
            continue
        rows.append(event_values(e, ct.content_sha256(e), dataset))
    return rows, bad

def _create_temp_tables(conn: Connection) -> None:
    conn.execute(text("CREATE TEMP TABLE IF NOT EXISTS tmp_events (LIKE events INCLUDING DEFAULTS) "
                      "ON COMMIT DELETE ROWS"))
    conn.execute(text("CREATE TEMP TABLE IF NOT EXISTS tmp_sources (LIKE event_sources INCLUDING DEFAULTS) "
                      "ON COMMIT DELETE ROWS"))

def _registry(conn: Connection) -> dict[str, dict]:
    t = schema.ingest_files
    rows = conn.execute(select(t.c.path, t.c.id, t.c.size, t.c.sha256, t.c.status)).mappings()
    return {r["path"]: dict(r) for r in rows}

def _upsert_file(conn: Connection, item: FileItem, size: int | None, sha: str | None,
                 status: str, error: str | None = None, rows: list[dict] | None = None) -> int:
    t = schema.ingest_files
    times = [r["event_time"] for r in rows] if rows else []
    values = {
        "source": item.source, "path": item.rel, "size": size if size is not None else -1,
        "sha256": sha or "", "status": status, "error": error,
        "last_modified": actors.parse_time(item.last_modified) if item.last_modified else None,
        "records": len(rows) if rows is not None else None,
        "event_time_min": min(times) if times else None,
        "event_time_max": max(times) if times else None,
    }
    stmt = pg_insert(t).values(**values)
    stmt = stmt.on_conflict_do_update(
        index_elements=[t.c.path],
        set_={**{k: stmt.excluded[k] for k in values if k != "path"}, "imported_at": func.now()},
    ).returning(t.c.id)
    return conn.execute(stmt).scalar_one()

def _load(conn: Connection, file_id: int, item: FileItem, rows: list[dict]) -> tuple[int, int]:
    cols = ", ".join(EVENT_COLUMNS)
    scols = ", ".join(SOURCE_COLUMNS)
    with conn.connection.driver_connection.cursor() as cur:
        with cur.copy(f"COPY tmp_events ({cols}) FROM STDIN") as copy:
            for values in rows:
                copy.write_row(_copy_row(values))
        cur.execute(f"INSERT INTO events ({cols}) SELECT {cols} FROM tmp_events "
                    "ON CONFLICT (dataset, event_id) DO NOTHING")
        new_events = cur.rowcount
        with cur.copy(f"COPY tmp_sources ({scols}) FROM STDIN") as copy:
            for values in rows:
                copy.write_row((item.dataset, values["event_id"], file_id, item.source, item.run_id,
                                values["raw_sha256"]))
        cur.execute(f"INSERT INTO event_sources ({scols}) SELECT {scols} FROM tmp_sources "
                    "ON CONFLICT (dataset, event_id, file_id) DO NOTHING")
        new_sources = cur.rowcount
    return new_events, new_sources

def _error_type(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    return type(orig if orig is not None else exc).__name__

def import_file(conn: Connection, item: FileItem, registry: dict[str, dict], stats: SourceStats,
                errors: list[dict]) -> None:
    stats.files += 1
    size = sha = None
    try:
        size, sha = file_digest(item.path)
        prev = registry.get(item.rel)
        if prev and prev["status"] == "ok" and prev["size"] == size and prev["sha256"] == sha:
            stats.unchanged += 1
            return
        rows, bad = prepare(read_records(item), item.dataset)
        with conn.begin():
            file_id = _upsert_file(conn, item, size, sha, "ok", rows=rows)
            if prev:
                conn.execute(delete(schema.event_sources).where(schema.event_sources.c.file_id == file_id))
            new_events, new_sources = _load(conn, file_id, item, rows)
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
    stats.records += len(rows) + bad
    stats.bad_records += bad
    stats.new_events += new_events
    stats.new_sources += new_sources

def upsert_eh_exports(conn: Connection, items: list[FileItem], registry: dict[str, dict]) -> int:
    t = schema.eh_exports
    n = 0
    with conn.begin():
        for item in items:
            m = item.manifest
            reg = registry.get(item.rel) or {}
            if not m or not isinstance(m.get("window"), dict) or reg.get("status") != "ok":
                continue
            values = {
                "region": item.source.split(":", 1)[1], "run_id": item.run_id,
                "window_start": actors.parse_time(m["window"]["start"]),
                "window_end": actors.parse_time(m["window"]["end"]),
                "started_at": actors.parse_time(m["started_at"]) if m.get("started_at") else None,
                "finished_at": actors.parse_time(m["finished_at"]) if m.get("finished_at") else None,
                "events": m.get("events"), "requests": m.get("requests"), "trigger": m.get("trigger"),
                "tool": m.get("tool"), "caller_arn": m.get("caller_arn"),
                "content_sha256": m.get("content_sha256"), "manifest": m, "file_id": reg.get("id"),
            }
            stmt = pg_insert(t).values(**values)
            conn.execute(stmt.on_conflict_do_update(
                index_elements=[t.c.region, t.c.run_id],
                set_={k: stmt.excluded[k] for k in values if k not in ("region", "run_id")}))
            n += 1
    return n

def import_cloudtrail(engine: Engine, data_dir: Path) -> dict:
    started = datetime.now(timezone.utc)
    items = trail_files(data_dir) + event_history_files(data_dir)
    stats: dict[str, SourceStats] = {}
    errors: list[dict] = []
    with engine.connect() as conn:
        got = conn.execute(select(func.pg_try_advisory_lock(func.hashtext(LOCK_KEY)))).scalar_one()
        conn.commit()
        if not got:
            return {"status": "skipped", "reason": "busy", "started_at": iso(started)}
        try:
            with conn.begin():
                _create_temp_tables(conn)
            registry = _registry(conn)
            conn.commit()
            for item in items:
                import_file(conn, item, registry, stats.setdefault(item.source, SourceStats()), errors)
            eh_exports = upsert_eh_exports(conn, [i for i in items if i.run_id], registry)
            ev, src = schema.events, schema.event_sources
            totals = {
                "events": conn.execute(select(func.count()).select_from(ev)
                                       .where(ev.c.dataset == DATASET)).scalar_one(),
                "event_sources": conn.execute(select(func.count()).select_from(src)
                                              .where(src.c.dataset == DATASET)).scalar_one(),
                "eh_exports": eh_exports,
            }
            conn.commit()
        finally:
            conn.execute(select(func.pg_advisory_unlock(func.hashtext(LOCK_KEY))))
            conn.commit()
    return {
        "status": "error" if errors else "ok",
        "started_at": iso(started),
        "finished_at": iso(datetime.now(timezone.utc)),
        "sources": {name: asdict(s) for name, s in sorted(stats.items())},
        "totals": totals,
        "errors": errors,
    }
