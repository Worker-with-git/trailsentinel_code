from __future__ import annotations

import fcntl
import json
import platform
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

import boto3
import botocore
from botocore.config import Config

from . import T0, archive
from . import eventhistory as eh
from .awsutil import NotAgentSession, Skip, account_of, agent_identity, error_type
from .s3mirror import day_prefixes, load_index, mirror, save_index, write_json_atomic

ALL_PARTS = ("eh", "trail", "ops", "archive")
PARTS = ALL_PARTS
FAST_PARTS = ("trail", "ops")
S3_REGION = "us-east-2"
TRAIL_REGION = "us-east-2"
OPS_PREFIXES = ("manifests/generator/", "human-sessions/", "plans/human/")
STATUS_VERSION = 1
S3_CONFIG = Config(retries={"mode": "standard", "max_attempts": 8},
                   user_agent_extra=eh.USER_AGENT_EXTRA)

@dataclass
class Ctx:
    session: object
    data: Path
    caller_arn: str
    account: str
    now: datetime
    args: object

def trail_bucket(account: str) -> str:
    return f"trailsentinel-trail-{account}-use2"

def ops_bucket(account: str) -> str:
    return f"trailsentinel-ops-{account}-use2"

def part_eh(ctx: Ctx) -> dict:
    out_root = ctx.data / "raw" / "event-history"
    run_id = "run-" + ctx.now.strftime("%Y%m%dT%H%M%SZ")
    meta = {"profile": ctx.args.profile, "caller_arn": ctx.caller_arn,
            "user_agent_extra": eh.USER_AGENT_EXTRA, "trigger": ctx.args.trigger,
            "versions": {"python": platform.python_version(), "boto3": boto3.__version__,
                         "botocore": botocore.__version__}}
    result: dict = {}
    for region in eh.REGIONS:
        plan = eh.plan_window(eh.load_windows(out_root, region), ctx.now, T0,
                              ctx.args.eh_start.get(region))
        if plan is None:
            res = {"status": "skipped", "reason": "no-new-window"}
        else:
            m = eh.export_region(ctx.session, region, plan["start"], plan["end"], out_root,
                                 run_id, ctx.args.min_interval, meta, tool="trailsentinel sync")
            res = {"status": "ok", "run_id": run_id, "window": m["window"], "events": m["events"],
                   "requests": m["requests"]}
            if plan["note"]:
                res["note"] = plan["note"]
        windows = eh.load_windows(out_root, region)
        until = max((end for _, end in windows), default=T0)
        res["covered_until"] = eh.iso(until)
        res["gaps_since_t0"] = [[eh.iso(a), eh.iso(b)] for a, b in eh.gaps(windows, T0, until)]
        result[region] = res
    return result

def part_s3(ctx: Ctx, name: str, bucket: str, root: Path, prefixes=None, day_base=None) -> dict:
    index_path = ctx.data / "sync" / "index" / f"{name}.json"
    index = load_index(index_path, bucket)
    if day_base is not None:
        prefixes = day_prefixes(day_base, None if ctx.args.trail_full else index.get("last_ok"),
                                ctx.now)
    s3 = ctx.session.client("s3", region_name=S3_REGION, config=S3_CONFIG)
    try:
        stats = mirror(s3, bucket, prefixes, root, index)
    finally:
        save_index(index_path, index)
    index["last_ok"] = eh.iso(ctx.now)
    save_index(index_path, index)
    return {"status": "ok", "prefixes": len(prefixes), **stats}

def part_trail(ctx: Ctx) -> dict:
    base = f"AWSLogs/{ctx.account}/CloudTrail/{TRAIL_REGION}/"
    return part_s3(ctx, "trail", trail_bucket(ctx.account), ctx.data / "raw" / "trail-s3",
                   day_base=base)

def part_ops(ctx: Ctx) -> dict:
    return part_s3(ctx, "ops", ops_bucket(ctx.account), ctx.data / "raw" / "ops",
                   prefixes=OPS_PREFIXES)

def part_archive(ctx: Ctx) -> dict:
    s3 = ctx.session.client("s3", region_name=S3_REGION, config=S3_CONFIG)
    return archive.run(s3, ops_bucket(ctx.account), ctx.data, ctx.now)

PART_FUNCS = {"eh": part_eh, "trail": part_trail, "ops": part_ops, "archive": part_archive}

def read_status(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"version": STATUS_VERSION, "last": None, "last_ok": None}

def _default_import_after(data: Path) -> tuple[int, dict]:
    from .ingest import run as ingest_run

    return ingest_run.run_import("own", data, if_changed=True)

def _compact_import_summary(report: dict) -> dict:
    ct = report.get("cloudtrail") or {}
    jr = report.get("journals") or {}
    ct_imported = sum(int(s.get("imported") or 0) for s in (ct.get("sources") or {}).values() if isinstance(s, dict))
    jr_imported = sum(int(s.get("imported") or 0) for s in (jr.get("sources") or {}).values() if isinstance(s, dict))
    out: dict = {
        "status": report.get("status"),
        "what": report.get("what"),
        "cloudtrail_imported": ct_imported,
        "journals_imported": jr_imported,
        "labels_status": (report.get("labels") or {}).get("status"),
        "sessions_status": (report.get("sessions") or {}).get("status"),
    }
    if report.get("error"):
        out["error"] = report["error"]
    return out

def _newest_time(*timestamps: str | None) -> datetime | None:
    parsed = []
    for ts in timestamps:
        if ts:
            try:
                parsed.append(eh.parse_time(ts))
            except ValueError:
                continue
    return max(parsed) if parsed else None

def run(
    args,
    session_factory=None,
    clock=eh.utc_now,
    import_runner: Callable[[Path], tuple[int, dict]] | None = None,
) -> int:
    data = Path(args.data_dir)
    sync_dir = data / "sync"
    sync_dir.mkdir(parents=True, exist_ok=True)
    with open(sync_dir / ".lock", "a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"status": "skipped", "reason": "locked"}))
            return 0
        return _run_locked(
            args,
            session_factory or boto3.Session,
            clock,
            data,
            sync_dir,
            import_runner=import_runner or _default_import_after,
        )

def _run_locked(args, session_factory, clock, data: Path, sync_dir: Path, *, import_runner) -> int:
    status_path = sync_dir / "status.json"
    status = read_status(status_path)
    now = clock()
    fast = bool(getattr(args, "fast", False))
    ops_interval_minutes = getattr(args, "ops_interval_minutes", None)
    min_interval_minutes = getattr(args, "min_interval_minutes", None)
    import_after = bool(getattr(args, "import_after", False))

    parts = list(dict.fromkeys(args.only)) if args.only else list(FAST_PARTS if fast else PARTS)
    attempt: dict = {
        "started_at": eh.iso(now),
        "trigger": args.trigger,
        "parts_requested": parts,
        "parts": {},
    }
    if fast:
        attempt["mode"] = "fast"

    def finish(state: str, code: int, **extra) -> int:
        finished_now = clock()
        attempt.update(status=state, finished_at=eh.iso(finished_now), **extra)
        status["last"] = attempt
        if state == "ok":
            if set(parts) == set(PARTS):
                status["last_ok"] = attempt
            elif fast:
                status["last_fast_ok"] = attempt
            if (attempt.get("parts") or {}).get("ops", {}).get("status") == "ok":
                status["last_ops_ok"] = eh.iso(finished_now)
        write_json_atomic(status_path, status)
        print(json.dumps(attempt, ensure_ascii=False, sort_keys=True))
        return code

    last_ok = (status.get("last_ok") or {}).get("finished_at")
    last_fast_ok = (status.get("last_fast_ok") or {}).get("finished_at")
    if (args.min_interval_hours and last_ok
            and now - eh.parse_time(last_ok) < timedelta(hours=args.min_interval_hours)):
        return finish("skipped", 0, reason="recent")
    if min_interval_minutes:
        ref = _newest_time(last_fast_ok, last_ok) if fast else _newest_time(last_ok)
        if ref is not None and now - ref < timedelta(minutes=min_interval_minutes):
            return finish("skipped", 0, reason="recent")
    try:
        session = session_factory(profile_name=args.profile)
        caller = agent_identity(session, eh.USER_AGENT_EXTRA)
    except Skip as exc:
        return finish("skipped", 0, reason=exc.args[0], error=exc.args[1])
    except NotAgentSession:
        return finish("error", 1, error="NotAgentSession")
    except Exception as exc:
        return finish("error", 1, error=error_type(exc))

    ctx = Ctx(session, data, caller, account_of(caller), clock(), args)
    ok = True
    last_ops_ref = _newest_time(status.get("last_ops_ok"), last_ok)
    for part in parts:
        if (
            fast
            and part == "ops"
            and ops_interval_minutes
            and last_ops_ref is not None
            and ctx.now - last_ops_ref < timedelta(minutes=ops_interval_minutes)
        ):
            attempt["parts"][part] = {"status": "skipped", "reason": "recent"}
            continue
        try:
            attempt["parts"][part] = PART_FUNCS[part](ctx)
        except Exception as exc:
            attempt["parts"][part] = {"status": "error", "error": error_type(exc)}
            ok = False

    if ok and import_after:
        try:
            imp_code, imp_report = import_runner(data)
            attempt["import"] = _compact_import_summary(imp_report)
            if imp_code != 0:
                ok = False
        except Exception as exc:
            attempt["import"] = {"status": "error", "error": error_type(exc)}
            ok = False

    return finish("ok" if ok else "error", 0 if ok else 1)
