from __future__ import annotations

import gzip
import json
import shutil
import tarfile
import zlib
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.engine import Engine

from ..store import schema
from . import cloudtrail as imp

DATASET = schema.DATASET_FLAWS
SOURCE = "flaws"
FLAWS_DIR = Path("raw/flaws")
MANIFEST = "manifest.json"
EXTRACTED = "extracted"
PARTIAL = "extracted.partial"
MAX_JSON_BYTES = 1 << 30

class UnsafeArchive(ValueError):
    pass

def dataset_dirs(data_dir: Path) -> list[Path]:
    root = data_dir / FLAWS_DIR
    if not root.is_dir():
        return []
    return sorted(p for p in root.iterdir() if p.is_dir() and (p / MANIFEST).is_file())

def load_manifest(d: Path) -> dict:
    try:
        m = json.loads((d / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise imp.ManifestError(f"{d.name}: manifest.json не читается") from exc
    name = m.get("file") if isinstance(m, dict) else None
    if (not isinstance(name, str) or Path(name).name != name or name in ("", ".", "..")
            or not isinstance(m.get("size"), int) or not isinstance(m.get("sha256"), str)):
        raise imp.ManifestError(f"{d.name}: в manifest.json нет file, size и sha256")
    return m

def member_filter(member: tarfile.TarInfo, dest: str) -> tarfile.TarInfo:
    member = tarfile.data_filter(member, dest)
    if not (member.isfile() or member.isdir()):
        raise UnsafeArchive(f"в архиве не файл и не каталог: {member.name}")
    return member

def extract(tar_path: Path, dest: Path) -> int:
    partial = dest.parent / PARTIAL
    if partial.exists():
        raise UnsafeArchive(f"{partial.name} остался от прерванной распаковки: проверьте и удалите вручную")
    partial.mkdir()
    try:
        with tarfile.open(tar_path, mode="r:") as tf:
            tf.extractall(partial, filter=member_filter)
        files = sum(1 for p in partial.rglob("*") if p.is_file())
        partial.rename(dest)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    return files

def ensure_extracted(d: Path, manifest: dict) -> int | None:
    dest = d / EXTRACTED
    if dest.is_dir():
        return None
    size, sha = imp.file_digest(d / manifest["file"])
    if size != manifest["size"] or sha != manifest["sha256"]:
        raise imp.ContentMismatch(f"{d.name}: размер или sha256 архива не совпали с manifest.json")
    return extract(d / manifest["file"], dest)

def read_chunk(path: Path) -> list[dict]:
    try:
        with gzip.open(path, "rb") as f:
            data = f.read(MAX_JSON_BYTES + 1)
    except (EOFError, zlib.error) as exc:
        raise ValueError(f"{path.name}: повреждённый gzip") from exc
    if len(data) > MAX_JSON_BYTES:
        raise ValueError(f"{path.name}: больше {MAX_JSON_BYTES} байт после распаковки")
    try:
        obj = json.loads(data)
    except RecursionError as exc:
        raise ValueError(f"{path.name}: слишком глубокая вложенность JSON") from exc
    records = obj.get("Records") if isinstance(obj, dict) else None
    if not isinstance(records, list):
        raise ValueError("в файле нет списка Records")
    return records

def chunk_files(data_dir: Path) -> list[imp.FileItem]:
    items = []
    for d in dataset_dirs(data_dir):
        extracted = d / EXTRACTED
        if not extracted.is_dir():
            continue
        for path in sorted(extracted.rglob("*.json.gz")):
            if path.is_file() and not path.is_symlink():
                items.append(imp.FileItem(SOURCE, path, path.relative_to(data_dir).as_posix(),
                                          dataset=DATASET, reader=read_chunk))
    return items

def import_flaws(engine: Engine, data_dir: Path) -> dict:
    started = datetime.now(timezone.utc)
    dirs = dataset_dirs(data_dir)
    errors: list[dict] = []
    extracted: dict[str, int] = {}
    stats = imp.SourceStats()
    with engine.connect() as conn:
        got = conn.execute(select(func.pg_try_advisory_lock(func.hashtext(imp.LOCK_KEY)))).scalar_one()
        conn.commit()
        if not got:
            return {"status": "skipped", "reason": "busy", "started_at": imp.iso(started)}
        try:
            for d in dirs:
                rel = d.relative_to(data_dir).as_posix()
                try:
                    n = ensure_extracted(d, load_manifest(d))
                except (OSError, ValueError, tarfile.TarError) as exc:
                    errors.append({"path": rel, "error": imp._error_type(exc)})
                    continue
                if n is not None:
                    extracted[rel] = n
            with conn.begin():
                imp._create_temp_tables(conn)
            registry = imp._registry(conn)
            conn.commit()
            for item in chunk_files(data_dir):
                imp.import_file(conn, item, registry, stats, errors)
            ev, src, files = schema.events, schema.event_sources, schema.ingest_files
            ok_files = (files.c.source == SOURCE) & (files.c.status == "ok")
            totals = {
                "events": conn.execute(select(func.count()).select_from(ev)
                                       .where(ev.c.dataset == DATASET)).scalar_one(),
                "event_sources": conn.execute(select(func.count()).select_from(src)
                                              .where(src.c.dataset == DATASET)).scalar_one(),
                "files": conn.execute(select(func.count()).select_from(files).where(ok_files)).scalar_one(),
                "records": conn.execute(select(func.coalesce(func.sum(files.c.records), 0))
                                        .where(ok_files)).scalar_one(),
            }
            totals["repeats"] = totals["records"] - totals["events"]
            conn.commit()
        finally:
            conn.execute(select(func.pg_advisory_unlock(func.hashtext(imp.LOCK_KEY))))
            conn.commit()
    return {
        "status": "error" if errors else "ok",
        "started_at": imp.iso(started),
        "finished_at": imp.iso(datetime.now(timezone.utc)),
        "downloads": [d.relative_to(data_dir).as_posix() for d in dirs],
        "extracted": extracted,
        "sources": {SOURCE: asdict(stats)} if stats.files else {},
        "totals": totals,
        "errors": errors,
    }
