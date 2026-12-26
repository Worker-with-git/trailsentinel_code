from __future__ import annotations

import gzip
import hashlib
import json
import zlib
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from sqlalchemy import func, select, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from ..labels import training
from ..synthetic.batch import DATASET, EVENTS_FILE, MANIFEST_FILE, RESERVED
from . import cloudtrail as imp

SOURCE = DATASET
BATCH_DIR = Path("synthetic")
MAX_JSON_BYTES = 256 << 20

class BatchError(ValueError):
    pass

class ManifestMismatch(BatchError):
    pass

class BatchChanged(BatchError):
    pass

class EventIdCollision(BatchError):
    pass

class BatchNotImported(BatchError):
    pass

@dataclass(frozen=True)
class Batch:
    name: str
    path: Path
    rel: str

def batch_rel(name: str) -> str:
    return (BATCH_DIR / name / EVENTS_FILE).as_posix()

def batch_name_of(rel: str) -> str | None:
    parts = Path(rel).parts
    ok = len(parts) == 3 and parts[0] == BATCH_DIR.name and parts[2] == EVENTS_FILE
    return parts[1] if ok else None

def find_batches(data_dir: Path) -> tuple[list[Batch], list[dict]]:
    root = data_dir / BATCH_DIR
    if not root.is_dir():
        return [], []
    batches, skipped = [], []
    for d in sorted(root.iterdir()):
        if d.name in RESERVED or not (d.is_dir() or d.is_symlink()):
            continue
        rel = d.relative_to(data_dir).as_posix()
        if d.is_symlink() or (d / MANIFEST_FILE).is_symlink() or (d / EVENTS_FILE).is_symlink():
            skipped.append({"path": rel, "reason": "symlink"})
        elif not (d / MANIFEST_FILE).is_file():
            skipped.append({"path": rel, "reason": "no-manifest"})
        else:
            batches.append(Batch(d.name, d / EVENTS_FILE, batch_rel(d.name)))
    return batches, skipped

def _str_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)

def load_manifest(directory: Path, name: str) -> dict:
    try:
        m = json.loads((directory / MANIFEST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ManifestMismatch(f"{name}: manifest.json не читается") from exc
    if not isinstance(m, dict):
        raise ManifestMismatch(f"{name}: manifest.json — не объект")
    totals, expected = m.get("totals"), m.get("expected_sessions")
    sha, scenarios = m.get("events_sha256"), m.get("scenarios")
    bad = [field for field, ok in (
        ("batch", m.get("batch") == name),
        ("dataset", m.get("dataset") == DATASET),
        ("events_file", m.get("events_file") == EVENTS_FILE),
        ("events_sha256", isinstance(sha, str) and len(sha) == 64),
        ("totals.records", isinstance(totals, dict) and type(totals.get("records")) is int),
        ("expected_sessions.sessions", isinstance(expected, dict) and type(expected.get("sessions")) is int),
        ("scenarios", isinstance(scenarios, list) and all(
            isinstance(sc, dict) and all(_str_list(sc.get(k)) for k in ("events", "malicious", "sessions"))
            for sc in scenarios)),
    ) if not ok]
    if bad:
        raise ManifestMismatch(f"{name}: в manifest.json неверны поля: {', '.join(bad)}")
    return m

def manifest_ids(m: dict) -> tuple[set[str], set[str], set[str]]:
    events, malicious, sessions = set(), set(), set()
    for sc in m["scenarios"]:
        events.update(sc["events"])
        malicious.update(sc["malicious"])
        sessions.update(sc["sessions"])
    return events, malicious, sessions

def read_events(path: Path, manifest: dict) -> list[dict]:
    try:
        with gzip.open(path, "rb") as f:
            data = f.read(MAX_JSON_BYTES + 1)
    except (EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise ValueError(f"{path.parent.name}: повреждённый gzip") from exc
    if len(data) > MAX_JSON_BYTES:
        raise ValueError(f"{path.parent.name}: больше {MAX_JSON_BYTES} байт после распаковки")
    if hashlib.sha256(data).hexdigest() != manifest["events_sha256"]:
        raise imp.ContentMismatch(f"{path.parent.name}: sha256 содержимого не совпал с manifest.json")
    try:
        obj = json.loads(data)
    except RecursionError as exc:
        raise ValueError(f"{path.parent.name}: слишком глубокая вложенность JSON") from exc
    records = obj.get("Records") if isinstance(obj, dict) else None
    if not isinstance(records, list):
        raise ValueError(f"{path.parent.name}: в файле нет списка Records")
    return records

def prepare_batch(b: Batch, manifest: dict) -> list[dict]:
    rows, bad = imp.prepare(read_events(b.path, manifest), DATASET)
    ids = [r["event_id"] for r in rows]
    repeats = len(ids) - len(set(ids))
    if bad or repeats:
        raise ManifestMismatch(f"{b.name}: записей без обязательных полей {bad}, повторов eventID {repeats}")
    expected, _, _ = manifest_ids(manifest)
    if set(ids) != expected or len(ids) != manifest["totals"]["records"]:
        raise ManifestMismatch(f"{b.name}: eventID файла не совпали с манифестом (в файле {len(ids)}, в сценариях "
                               f"{len(expected)}, totals.records {manifest['totals']['records']}, общих "
                               f"{len(expected & set(ids))})")
    return rows

def import_batch(conn: Connection, b: Batch, registry: dict[str, dict], stats: imp.SourceStats,
                 errors: list[dict]) -> str:
    stats.files += 1
    try:
        manifest = load_manifest(b.path.parent, b.name)
        size, sha = imp.file_digest(b.path)
        prev = registry.get(b.rel)
        if prev and prev["status"] == "ok":
            if (prev["size"], prev["sha256"]) == (size, sha):
                stats.unchanged += 1
                return "unchanged"
            raise BatchChanged(f"{b.name}: файл событий изменился после импорта — `import synthetic --remove "
                               f"{b.name}`, затем `import synthetic`")
        rows = prepare_batch(b, manifest)
        item = imp.FileItem(SOURCE, b.path, b.rel, dataset=DATASET)
        with conn.begin():
            file_id = imp._upsert_file(conn, item, size, sha, "ok", rows=rows)
            new_events, new_sources = imp._load(conn, file_id, item, rows)
            if new_events != len(rows):
                raise EventIdCollision(f"{b.name}: {len(rows) - new_events} из {len(rows)} eventID уже есть в "
                                       f"наборе {DATASET}")
    except (OSError, ValueError, KeyError, TypeError, SQLAlchemyError, psycopg.Error) as exc:
        stats.errors += 1
        errors.append({"batch": b.name, "path": b.rel, "error": imp._error_type(exc),
                       "detail": str(exc) if isinstance(exc, BatchError) else None})
        return "error"
    registry[b.rel] = {"path": b.rel, "id": file_id, "size": size, "sha256": sha, "status": "ok"}
    stats.imported += 1
    stats.records += len(rows)
    stats.new_events += new_events
    stats.new_sources += new_sources
    return "imported"

SQL_TOTALS = """
    SELECT (SELECT count(*) FROM events WHERE dataset = :ds) AS events,
           (SELECT count(*) FROM event_sources WHERE dataset = :ds) AS event_sources,
           (SELECT count(*) FROM ingest_files WHERE source = :src) AS batches"""

def _totals(conn: Connection) -> dict:
    return dict(conn.execute(text(SQL_TOTALS), {"ds": DATASET, "src": SOURCE}).mappings().one())

def _locked(conn: Connection) -> bool:
    got = conn.execute(select(func.pg_try_advisory_lock(func.hashtext(imp.LOCK_KEY)))).scalar_one()
    conn.commit()
    return got

def _unlock(conn: Connection) -> None:
    conn.execute(select(func.pg_advisory_unlock(func.hashtext(imp.LOCK_KEY))))
    conn.commit()

def import_synthetic(engine: Engine, data_dir: Path) -> dict:
    started = datetime.now(timezone.utc)
    batches, skipped = find_batches(data_dir)
    errors: list[dict] = []
    outcome: dict[str, str] = {}
    stats = imp.SourceStats()
    with engine.connect() as conn:
        if not _locked(conn):
            return {"status": "skipped", "reason": "busy", "started_at": imp.iso(started)}
        try:
            with conn.begin():
                imp._create_temp_tables(conn)
            registry = imp._registry(conn)
            conn.commit()
            for b in batches:
                outcome[b.name] = import_batch(conn, b, registry, stats, errors)
            totals = _totals(conn)
            conn.commit()
        finally:
            _unlock(conn)
    return {
        "status": "error" if errors else "ok",
        "started_at": imp.iso(started),
        "finished_at": imp.iso(datetime.now(timezone.utc)),
        "batches": outcome,
        "skipped": skipped,
        "sources": {SOURCE: asdict(stats)} if stats.files else {},
        "totals": totals,
        "errors": errors,
    }

SQL_DELETE_EVENTS = """
    DELETE FROM events e
     WHERE e.dataset = :ds
       AND EXISTS (SELECT 1 FROM event_sources s
                    WHERE s.dataset = e.dataset AND s.event_id = e.event_id AND s.file_id = :f)
       AND NOT EXISTS (SELECT 1 FROM event_sources s
                        WHERE s.dataset = e.dataset AND s.event_id = e.event_id AND s.file_id <> :f)"""

def remove_batch(engine: Engine, name: str) -> dict:
    started = datetime.now(timezone.utc)
    rel = batch_rel(name)
    with engine.connect() as conn:
        if not _locked(conn):
            return {"status": "skipped", "reason": "busy", "started_at": imp.iso(started)}
        try:
            with conn.begin():
                file_id = conn.execute(text("SELECT id FROM ingest_files WHERE path = :p AND source = :src"),
                                       {"p": rel, "src": SOURCE}).scalar()
                if file_id is None:
                    removed = None
                else:
                    sources = conn.execute(text("SELECT count(*) FROM event_sources WHERE dataset = :ds "
                                                "AND file_id = :f"), {"ds": DATASET, "f": file_id}).scalar_one()
                    deleted = conn.execute(text(SQL_DELETE_EVENTS), {"ds": DATASET, "f": file_id}).rowcount
                    conn.execute(text("DELETE FROM ingest_files WHERE id = :f AND source = :src"),
                                 {"f": file_id, "src": SOURCE})
                    removed = {"events_deleted": deleted, "sources_deleted": sources, "shared_kept": sources - deleted}
            totals = _totals(conn)
            conn.commit()
        finally:
            _unlock(conn)
    out = {"started_at": imp.iso(started), "finished_at": imp.iso(datetime.now(timezone.utc)), "removed": name,
           "totals": totals}
    if removed is None:
        exc = BatchNotImported(f"{name}: партии нет в реестре импорта")
        return {"status": "error", **out,
                "errors": [{"batch": name, "path": rel, "error": type(exc).__name__, "detail": str(exc)}]}
    return {"status": "ok", **out, **removed, "errors": []}

SQL_CHECK_FILES = """
    SELECT id, path, size, sha256, records, event_time_min, event_time_max
      FROM ingest_files WHERE source = :src ORDER BY path"""
SQL_CHECK_ROWS = """
    SELECT s.file_id, e.event_id, e.session_id, e.is_training, e.actor_class
      FROM event_sources s JOIN events e ON e.dataset = s.dataset AND e.event_id = s.event_id
     WHERE s.dataset = :ds"""
SQL_CHECK_DATASET = """
    SELECT (SELECT count(*) FROM events WHERE dataset = :ds) AS events,
           (SELECT count(*) FROM sessions WHERE dataset = :ds) AS sessions,
           (SELECT count(*) FROM events e WHERE e.dataset = :ds AND NOT EXISTS (
                SELECT 1 FROM event_sources s WHERE s.dataset = e.dataset AND s.event_id = e.event_id)) AS without_batch"""

def _iso(dt: datetime | None) -> str | None:
    return imp.iso(dt) if dt else None

def check_batches(conn: Connection, data_dir: Path) -> dict:
    per_file: dict[int, dict] = defaultdict(lambda: {"events": set(), "sessions": set(), "training": 0,
                                                     "not_external": 0, "without_session": 0})
    event_files: dict[str, set[int]] = defaultdict(set)
    session_files: dict[str, set[int]] = defaultdict(set)
    for r in conn.execute(text(SQL_CHECK_ROWS), {"ds": DATASET}):
        p = per_file[r.file_id]
        p["events"].add(r.event_id)
        event_files[r.event_id].add(r.file_id)
        if r.session_id is None:
            p["without_session"] += 1
        else:
            p["sessions"].add(r.session_id)
            session_files[r.session_id].add(r.file_id)
        p["training"] += bool(r.is_training)
        p["not_external"] += r.actor_class != training.EXTERNAL_CLASS
    on_disk, skipped = find_batches(data_dir)
    disk = {b.rel: b for b in on_disk}
    files = conn.execute(text(SQL_CHECK_FILES), {"src": SOURCE}).mappings().all()
    batches: dict[str, dict] = {}
    problems: list[dict] = []
    for f in files:
        name = batch_name_of(f["path"]) or f["path"]
        p = per_file[f["id"]]
        info = {"events": len(p["events"]), "sessions": len(p["sessions"]), "training": p["training"],
                "not_external": p["not_external"], "without_session": p["without_session"],
                "first": _iso(f["event_time_min"]), "last": _iso(f["event_time_max"]), "on_disk": f["path"] in disk}
        batches[name] = info
        for code, n in (("training", p["training"]), ("not-external", p["not_external"])):
            if n:
                problems.append({"batch": name, "problem": code, "events": n})
        b = disk.get(f["path"])
        if b is None:
            problems.append({"batch": name, "problem": "missing-on-disk"})
            continue
        try:
            info["changed"] = imp.file_digest(b.path) != (f["size"], f["sha256"])
        except OSError:
            info["changed"] = True
        if info["changed"]:
            problems.append({"batch": name, "problem": "changed"})
        try:
            m = load_manifest(b.path.parent, b.name)
        except BatchError:
            problems.append({"batch": name, "problem": "manifest"})
            continue
        events, malicious, sessions = manifest_ids(m)
        cfg = m.get("config") if isinstance(m.get("config"), dict) else {}
        foreign = sum(1 for sid in p["sessions"] if len(session_files[sid]) > 1)
        info.update({
            "window": [cfg.get("start"), cfg.get("end")], "seed": cfg.get("seed"), "dev": cfg.get("dev"),
            "scenarios": len(m["scenarios"]), "manifest_events": len(events),
            "malicious": len(malicious & p["events"]), "manifest_malicious": len(malicious),
            "manifest_sessions": m["expected_sessions"]["sessions"], "foreign_sessions": foreign,
            "events_match": p["events"] == events,
            "sessions_match": (p["sessions"] == sessions and len(sessions) == m["expected_sessions"]["sessions"]
                               and not foreign),
        })
        if not info["events_match"]:
            problems.append({"batch": name, "problem": "events", "db": len(p["events"]), "manifest": len(events),
                             "common": len(p["events"] & events)})
        if not info["sessions_match"]:
            problems.append({"batch": name, "problem": "sessions", "db": len(p["sessions"]),
                             "manifest": m["expected_sessions"]["sessions"], "common": len(p["sessions"] & sessions),
                             "foreign": foreign})
    d = dict(conn.execute(text(SQL_CHECK_DATASET), {"ds": DATASET}).mappings().one())
    mixed = sum(1 for fs in session_files.values() if len(fs) > 1)
    multi = sum(1 for fs in event_files.values() if len(fs) > 1)
    for code, n in (("mixed-sessions", mixed), ("multi-batch", multi), ("without-batch", d["without_batch"])):
        if n:
            problems.append({"batch": None, "problem": code, "count": n})
    imported = {f["path"] for f in files}
    return {
        "status": "error" if problems else "ok",
        "batches": batches,
        "not_imported": [b.name for b in on_disk if b.rel not in imported],
        "skipped": skipped,
        "events": d["events"], "sessions": d["sessions"],
        "without_batch": d["without_batch"], "multi_batch": multi, "mixed_sessions": mixed,
        "problems": problems,
    }
