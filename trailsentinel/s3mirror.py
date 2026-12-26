from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath

from .eventhistory import iso, parse_time

INDEX_VERSION = 1
MD5_ETAG = re.compile(r"[0-9a-f]{32}")
CHUNK = 1 << 20

def write_json_atomic(path: Path, data, indent: int | None = 2) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=indent, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise

def load_index(path: Path, bucket: str) -> dict:
    if path.exists():
        index = json.loads(path.read_text(encoding="utf-8"))
        if index.get("bucket") != bucket:
            raise ValueError(f"индекс {path.name} — от другого бакета")
        return index
    return {"version": INDEX_VERSION, "bucket": bucket, "last_ok": None, "objects": {}}

def save_index(path: Path, index: dict) -> None:
    write_json_atomic(path, index, indent=None)

def local_path(root: Path, key: str) -> Path | None:
    parts = PurePosixPath(key).parts
    if not parts or key.startswith("/") or any(p in ("..", ".") for p in parts):
        return None
    return root.joinpath(*parts)

def md5_of(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()

def download(s3, bucket: str, key: str, dest: Path) -> dict:
    resp = s3.get_object(Bucket=bucket, Key=key)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".part-")
    size = 0
    try:
        with os.fdopen(fd, "wb") as f:
            body = resp["Body"]
            for chunk in iter(lambda: body.read(CHUNK), b""):
                f.write(chunk)
                size += len(chunk)
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    return {"size": size, "etag": resp["ETag"].strip('"'), "last_modified": iso(resp["LastModified"])}

def mirror(s3, bucket: str, prefixes, root: Path, index: dict) -> dict:
    objects = index["objects"]
    stats = {"listed": 0, "unchanged": 0, "adopted": 0, "downloaded": 0, "bytes": 0,
             "rejected": 0, "list_requests": 0}
    paginator = s3.get_paginator("list_objects_v2")
    for prefix in prefixes:
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            stats["list_requests"] += 1
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.endswith("/"):
                    continue
                dest = local_path(root, key)
                if dest is None:
                    stats["rejected"] += 1
                    continue
                stats["listed"] += 1
                etag, size = obj["ETag"].strip('"'), obj["Size"]
                known = objects.get(key)
                on_disk = dest.is_file() and dest.stat().st_size == size
                if known and known["etag"] == etag and known["size"] == size and on_disk:
                    stats["unchanged"] += 1
                    continue
                if not known and on_disk and MD5_ETAG.fullmatch(etag) and md5_of(dest) == etag:
                    objects[key] = {"size": size, "etag": etag,
                                    "last_modified": iso(obj["LastModified"])}
                    stats["adopted"] += 1
                    continue
                objects[key] = download(s3, bucket, key, dest)
                stats["downloaded"] += 1
                stats["bytes"] += objects[key]["size"]
    return stats

def day_prefixes(base: str, last_ok: str | None, now: datetime) -> list[str]:
    if not last_ok:
        return [base]
    first = min(parse_time(last_ok) - timedelta(days=1), now - timedelta(days=1)).date()
    days = (now.date() - first).days
    return [f"{base}{first + timedelta(days=i):%Y/%m/%d}/" for i in range(days + 1)]
