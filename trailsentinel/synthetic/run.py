from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from .. import awsutil
from ..store import db
from .batch import MANIFEST_FILE, RESERVED, BatchConfig, events_bytes, generate, write_batch
from .families import load_templates
from .iamsim import CACHE_FILE, SimCache, Simulator
from .visibility import load_selectors
from .world import load_world

UA_EXTRA = "trailsentinel-synthetic/1"

def _world(engine, cfg: BatchConfig):
    with engine.connect() as conn:
        conn.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        world = load_world(conn, cfg.start, cfg.end, load_selectors())
        conn.rollback()
    return world

def _simulator(profile: str) -> Simulator:
    import boto3
    from botocore.config import Config

    session = boto3.Session(profile_name=profile)
    awsutil.agent_identity(session, UA_EXTRA)
    return Simulator(session.client("iam", region_name="us-east-1", config=Config(user_agent_extra=UA_EXTRA)))

def _summary(manifest: dict) -> dict:
    t = manifest["totals"]
    return {"batch": manifest["batch"], "scenarios": t.get("scenarios", 0), "records": t.get("records", 0),
            "malicious": t.get("malicious", 0), "copied": t.get("copied", 0),
            "skipped": len(manifest["skipped"]), "sessions": manifest["expected_sessions"]["sessions"],
            "cross_scenario": len(manifest["expected_sessions"]["cross_scenario"]),
            "iam_requests": manifest["iam"]["requests_this_run"], "iam_entries": manifest["iam"]["entries"],
            "invisible": {k.split(":", 1)[1]: v for k, v in t.items() if k.startswith("invisible:")},
            "dropped": {k.split(":", 1)[1]: v for k, v in t.items() if k.startswith("dropped:")}}

def main(args: argparse.Namespace) -> int:
    data = Path(args.data_dir)
    if args.action == "realism":
        from . import realism
        return realism.main(args)
    if args.batch in RESERVED:
        print(json.dumps({"status": "error", "error": f"имя партии зарезервировано: {args.batch}"}, ensure_ascii=False))
        return 1
    cache = SimCache.load(data / CACHE_FILE)
    templates = load_templates()
    engine = db.make_engine()
    try:
        if args.action == "generate":
            if args.start >= args.end:
                raise ValueError("--start должен быть раньше --end")
            cfg = BatchConfig(args.batch, args.start, args.end, args.seed, args.per_mode, tuple(args.family or ()),
                              not args.no_denied_data, args.dev)
            world = _world(engine, cfg)
            sim = None if args.offline else _simulator(args.profile)
            records, manifest = generate(cfg, world, templates, cache, sim)
            out = write_batch(data / "synthetic" / cfg.name, records, manifest, args.overwrite)
            written = json.loads((out / MANIFEST_FILE).read_text(encoding="utf-8"))
            report = {"status": "ok", "action": "generate", **_summary(written),
                      "events_sha256": written["events_sha256"]}
            ok = True
        else:
            d = data / "synthetic" / args.batch
            manifest = json.loads((d / MANIFEST_FILE).read_text(encoding="utf-8"))
            cfg = BatchConfig.from_json(manifest["config"])
            world = _world(engine, cfg)
            records, again = generate(cfg, world, templates, cache, None)
            sha = hashlib.sha256(events_bytes(records)).hexdigest()
            same_templates = again["templates"] == manifest["templates"]
            same_samples = again["samples"] == manifest["samples"]
            ok = sha == manifest["events_sha256"] and same_templates and same_samples
            report = {"status": "ok" if ok else "mismatch", "action": "check", "batch": args.batch,
                      "events_sha256": sha, "manifest_sha256": manifest["events_sha256"],
                      "templates_same": same_templates, "samples_same": same_samples,
                      "records": len(records)}
    except (ValueError, LookupError, FileExistsError, FileNotFoundError, awsutil.NotAgentSession) as exc:
        print(json.dumps({"status": "error", "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 1
    except awsutil.Skip as exc:
        print(json.dumps({"status": "skipped", "reason": exc.args[0] if exc.args else "aws"}, ensure_ascii=False))
        return 1
    finally:
        engine.dispose()
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0 if ok else 1
