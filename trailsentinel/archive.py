from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Callable

from .eventhistory import iso
from .s3mirror import write_json_atomic

INDEX_VERSION = 1
PREFIX = "archive/"
SETTLE = timedelta(hours=1)
REGION_DIR = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d")
RUN_DIR = re.compile(r"run-\d{8}T\d{6}Z")
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
DAY_IN_PATH = re.compile(r"(?:^|/)(\d{4})/(\d{2})/(\d{2})/")

@dataclass
class Item:

    key: str
    source: str
    fingerprint: str
    build: Callable[[], bytes]
    files: int = 1

def fingerprint(entries) -> str:
    h = hashlib.sha256()
    for name, st in entries:
        h.update(f"{name}\t{st.st_size}\t{st.st_mtime_ns}\n".encode("utf-8"))
    return h.hexdigest()

def eh_items(data: Path) -> tuple[list[Item], int]:
    root = data / "raw" / "event-history"
    items: list[Item] = []
    rejected = 0
    if not root.is_dir():
        return items, rejected
    for region_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if not REGION_DIR.fullmatch(region_dir.name):
            rejected += 1
            continue
        for run_dir in sorted(p for p in region_dir.iterdir() if p.is_dir()):
            if run_dir.name.endswith(".partial"):
                continue
            manifest = run_dir / "manifest.json"
            try:
                name = json.loads(manifest.read_text(encoding="utf-8")).get("file")
            except (OSError, ValueError):
                name = None
            if (not RUN_DIR.fullmatch(run_dir.name) or not isinstance(name, str)
                    or not FILE_NAME.fullmatch(name) or name == manifest.name
                    or not (run_dir / name).is_file()):
                rejected += 1
                continue
            for path in (run_dir / name, manifest):
                key = f"{PREFIX}event-history/{region_dir.name}/{run_dir.name}/{path.name}"
                items.append(Item(key, path.relative_to(data).as_posix(),
                                  fingerprint([(path.name, path.stat())]), path.read_bytes))
    return items, rejected

def laptop_items(data: Path, now: datetime, settle: timedelta = SETTLE) -> tuple[list[Item], dict]:
    base = data / "laptop"
    root = base / "manifests"
    days: dict[date, list[tuple[str, Path, os.stat_result]]] = {}
    undated = 0
    if root.is_dir():
        for path in root.rglob("*"):
            rel_root = path.relative_to(root)
            if (path.is_symlink() or not path.is_file()
                    or any(part.startswith(".") for part in rel_root.parts)):
                continue
            rel = path.relative_to(base).as_posix()
            m = DAY_IN_PATH.search(rel)
            try:
                day = date(int(m[1]), int(m[2]), int(m[3])) if m else None
            except ValueError:
                day = None
            if day is None:
                undated += 1
                continue
            days.setdefault(day, []).append((rel, path, path.stat()))
    items: list[Item] = []
    open_days = 0
    today = now.date()
    for day, files in sorted(days.items()):
        newest = max(st.st_mtime for _, _, st in files)
        if day >= today or now.timestamp() - newest < settle.total_seconds():
            open_days += 1
            continue
        files.sort(key=lambda f: f[0])
        members = [(rel, path) for rel, path, _ in files]
        items.append(Item(f"{PREFIX}laptop/{day:%Y/%m/%d}.tar.gz",
                          f"laptop/manifests ({day.isoformat()})",
                          fingerprint([(rel, st) for rel, _, st in files]),
                          lambda members=members: day_tar_gz(members), files=len(files)))
    return items, {"open_days": open_days, "undated": undated}

def day_tar_gz(members: list[tuple[str, Path]]) -> bytes:
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for arcname, path in sorted(members):
                body = path.read_bytes()
                info = tarfile.TarInfo(arcname)
                info.size = len(body)
                info.mtime = 0
                info.mode = 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(body))
    return raw.getvalue()

def put_if_absent(s3, bucket: str, key: str, body: bytes, md5_hex: str) -> dict:
    from botocore.exceptions import ClientError

    if not key.startswith(PREFIX):
        raise ValueError(f"запись разрешена только в {PREFIX}: {key}")
    try:
        resp = s3.put_object(Bucket=bucket, Key=key, Body=body, IfNoneMatch="*")
        return {"result": "uploaded", "etag": resp["ETag"].strip('"'),
                "version_id": resp.get("VersionId"), "requests": 1}
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata") or {}
        code = (exc.response.get("Error") or {}).get("Code")
        if meta.get("HTTPStatusCode") != 412 and code != "PreconditionFailed":
            raise
    head = s3.head_object(Bucket=bucket, Key=key)
    etag = head["ETag"].strip('"')
    return {"result": "exists-same" if etag == md5_hex else "conflict", "etag": etag,
            "version_id": head.get("VersionId"), "requests": 2}

def load_index(path: Path, bucket: str) -> dict:
    if path.exists():
        index = json.loads(path.read_text(encoding="utf-8"))
        if index.get("bucket") != bucket:
            raise ValueError(f"указатель {path.name} — от другого бакета")
        index.setdefault("conflicts", {})
        return index
    return {"version": INDEX_VERSION, "bucket": bucket, "last_run": None, "objects": {},
            "conflicts": {}}

def latest(index: dict) -> dict:
    out: dict = {}
    for key in index["objects"]:
        parts = key.split("/")
        if parts[1] == "event-history":
            out[parts[2]] = max(out.get(parts[2], ""), parts[3])
        elif parts[1] == "laptop":
            day = "-".join(parts[2:4] + [parts[4].split(".")[0]])
            out["laptop"] = max(out.get("laptop", ""), day)
    return dict(sorted(out.items()))

def run(s3, bucket: str, data: Path, now: datetime, log=None) -> dict:
    log = log or sys.stderr
    index_path = data / "sync" / "archive-index.json"
    index = load_index(index_path, bucket)
    eh, rejected = eh_items(data)
    laptop, laptop_stats = laptop_items(data, now)
    stats = {"objects": 0, "unchanged": 0, "uploaded": 0, "exists_same": 0, "conflicts": 0,
             "local_changed": 0, "etag_not_md5": 0, "bytes": 0, "requests": 0,
             "rejected": rejected, **laptop_stats}
    objects, conflicts = index["objects"], index["conflicts"]
    try:
        for item in eh + laptop:
            stats["objects"] += 1
            entry = objects.get(item.key)
            if entry and entry["fingerprint"] == item.fingerprint:
                stats["unchanged"] += 1
                continue
            known = conflicts.get(item.key)
            if known and known["fingerprint"] == item.fingerprint:
                stats["conflicts"] += 1
                continue
            body = item.build()
            md5_hex = hashlib.md5(body).hexdigest()
            if entry:
                if entry["md5"] == md5_hex:
                    entry["fingerprint"] = item.fingerprint
                    stats["unchanged"] += 1
                else:
                    stats["local_changed"] += 1
                    print(f"archive: {item.source} изменился после архивации {item.key}; "
                          "в архиве остаётся прежний", file=log)
                continue
            r = put_if_absent(s3, bucket, item.key, body, md5_hex)
            stats["requests"] += r["requests"]
            if r["result"] == "conflict":
                stats["conflicts"] += 1
                conflicts[item.key] = {"source": item.source, "md5": md5_hex, "etag": r["etag"],
                                       "version_id": r["version_id"], "seen_at": iso(now),
                                       "fingerprint": item.fingerprint}
                print(f"archive: конфликт {item.key}: в архиве ETag {r['etag']}, локально MD5 "
                      f"{md5_hex}; не перезаписывается", file=log)
                continue
            if r["result"] == "uploaded":
                stats["uploaded"] += 1
                stats["bytes"] += len(body)
                stats["etag_not_md5"] += r["etag"] != md5_hex
            else:
                stats["exists_same"] += 1
            conflicts.pop(item.key, None)
            objects[item.key] = {"source": item.source, "files": item.files, "size": len(body),
                                 "md5": md5_hex, "sha256": hashlib.sha256(body).hexdigest(),
                                 "etag": r["etag"], "version_id": r["version_id"],
                                 "result": r["result"], "archived_at": iso(now),
                                 "fingerprint": item.fingerprint}
    finally:
        index["last_run"] = iso(now)
        write_json_atomic(index_path, index)
    return {"status": "ok", **stats, "archived_total": len(objects), "latest": latest(index)}
