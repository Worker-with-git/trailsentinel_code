from __future__ import annotations

import gzip
import hashlib
import json
import re
from pathlib import Path

VERSION_SUFFIX = re.compile(r"20\d{6}(?:v\d+)?$")
EVENT_NAMES = {
    ("s3", "ListObjectsV2"): "ListObjects",
    ("s3", "GetPublicAccessBlock"): "GetBucketPublicAccessBlock",
}

def event_name(name: str | None) -> str:
    return VERSION_SUFFIX.sub("", name or "")

def expected_name(service: str, operation: str) -> str:
    return EVENT_NAMES.get((service, operation), operation)

def arn_session_name(arn: str | None) -> str:
    arn = arn or ""
    return arn.rsplit("/", 1)[-1] if ":assumed-role/" in arn else ""

def session_name(e: dict) -> str:
    return arn_session_name((e.get("userIdentity") or {}).get("arn"))

def canonical_json(e: dict) -> str:
    return json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def content_sha256(e: dict) -> str:
    return hashlib.sha256(canonical_json(e).encode("utf-8")).hexdigest()

def read_trail_file(path: Path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        data = json.load(f)
    records = data.get("Records") if isinstance(data, dict) else None
    if not isinstance(records, list):
        raise ValueError("в файле нет списка Records")
    return records

def read_event_history_file(path: Path) -> tuple[list[dict], str]:
    digest = hashlib.sha256()
    records = []
    with gzip.open(path, "rb") as f:
        for line in f:
            digest.update(line)
            if line.strip():
                records.append(json.loads(json.loads(line)["CloudTrailEvent"]))
    return records, digest.hexdigest()
