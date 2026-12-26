from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from botocore.config import Config

TOOL_VERSION = 1
USER_AGENT_EXTRA = f"trailsentinel-export/{TOOL_VERSION}"
RETENTION = timedelta(days=90)
PAGE_SIZE = 50
MIN_INTERVAL_S = 0.6
MIN_LAG = timedelta(minutes=30)
OVERLAP = timedelta(minutes=10)
MIN_WINDOW = timedelta(minutes=15)
REGIONS = ("us-east-1", "us-east-2")

Window = tuple[datetime, datetime]

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def parse_time(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise argparse.ArgumentTypeError(f"нужен часовой пояс, например 2026-11-16T22:45:00Z: {value}")
    return dt.astimezone(timezone.utc)

def export_region(session, region: str, start: datetime, end: datetime, out_root: Path,
                  run_id: str, min_interval: float, meta: dict,
                  tool: str = "tools/export_event_history.py") -> dict:
    client = session.client(
        "cloudtrail",
        region_name=region,
        config=Config(retries={"mode": "standard", "max_attempts": 8},
                      user_agent_extra=USER_AGENT_EXTRA),
    )
    run_dir = out_root / region / run_id
    tmp_dir = out_root / region / f"{run_id}.partial"
    if run_dir.exists() or tmp_dir.exists():
        raise SystemExit(f"каталог запуска уже есть: {run_dir}")
    tmp_dir.mkdir(parents=True)

    started = utc_now()
    params = {"StartTime": start, "EndTime": end, "MaxResults": PAGE_SIZE}
    digest = hashlib.sha256()
    seen: set[str] = set()
    duplicates = events = requests = 0
    tmin = tmax = None
    last_call = 0.0
    token = None

    with gzip.GzipFile(tmp_dir / "events.jsonl.gz", "wb", mtime=0) as gz:
        while True:
            wait = min_interval - (time.monotonic() - last_call)
            if wait > 0:
                time.sleep(wait)
            last_call = time.monotonic()
            resp = client.lookup_events(**params, **({"NextToken": token} if token else {}))
            requests += 1
            for ev in resp.get("Events", []):
                t = ev["EventTime"]
                rec = dict(ev, EventTime=iso(t))
                line = (json.dumps(rec, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":")) + "\n").encode("utf-8")
                gz.write(line)
                digest.update(line)
                events += 1
                if ev["EventId"] in seen:
                    duplicates += 1
                seen.add(ev["EventId"])
                tmin = t if tmin is None or t < tmin else tmin
                tmax = t if tmax is None or t > tmax else tmax
            token = resp.get("NextToken")
            if requests % 20 == 0:
                print(f"  {region}: запросов {requests}, событий {events}", file=sys.stderr)
            if not token:
                break

    finished = utc_now()
    manifest = {
        "tool": tool,
        "tool_version": TOOL_VERSION,
        "run_id": run_id,
        "region": region,
        "window": {"start": iso(start), "end": iso(end)},
        "started_at": iso(started),
        "finished_at": iso(finished),
        "lag_minutes_at_start": round((started - end).total_seconds() / 60, 1),
        "requests": requests,
        "page_size": PAGE_SIZE,
        "min_interval_s": min_interval,
        "events": events,
        "unique_event_ids": len(seen),
        "duplicate_event_ids": duplicates,
        "event_time_min": iso(tmin) if tmin else None,
        "event_time_max": iso(tmax) if tmax else None,
        "file": "events.jsonl.gz",
        "content_sha256": digest.hexdigest(),
        **meta,
    }
    (tmp_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.rename(tmp_dir, run_dir)
    return manifest

def load_run(run_dir: Path) -> tuple[dict, dict[str, dict]]:
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    records: dict[str, dict] = {}
    with gzip.open(run_dir / manifest["file"], "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            records[rec["EventId"]] = rec
    return manifest, records

def load_windows(out_root: Path, region: str) -> list[Window]:
    region_dir = out_root / region
    windows: list[Window] = []
    if not region_dir.is_dir():
        return windows
    for manifest in sorted(region_dir.glob("*/manifest.json")):
        if manifest.parent.name.endswith(".partial"):
            continue
        w = json.loads(manifest.read_text(encoding="utf-8"))["window"]
        windows.append((parse_time(w["start"]), parse_time(w["end"])))
    return windows

def merge_windows(windows) -> list[Window]:
    merged: list[Window] = []
    for start, end in sorted(windows):
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged

def first_uncovered(windows, since: datetime) -> datetime:
    t = since
    for start, end in merge_windows(windows):
        if end < t:
            continue
        if start > t:
            break
        t = end
    return t

def gaps(windows, since: datetime, until: datetime) -> list[Window]:
    out: list[Window] = []
    t = since
    for start, end in merge_windows(windows):
        if end < t:
            continue
        if start > until:
            break
        if start > t:
            out.append((t, start))
        t = max(t, end)
        if t >= until:
            return out
    if t < until:
        out.append((t, until))
    return out

def plan_window(windows, now: datetime, since: datetime,
                start: datetime | None = None) -> dict | None:
    end = (now - MIN_LAG).replace(second=0, microsecond=0)
    if start is None:
        start = first_uncovered(windows, since) - OVERLAP
    note = None
    oldest = (now - RETENTION + timedelta(hours=1)).replace(second=0, microsecond=0)
    if start < oldest:
        start, note = oldest, "начало старше 90 дней: сдвинуто, часть событий уже недоступна"
    if end - start < MIN_WINDOW:
        return None
    return {"start": start, "end": end, "note": note}
