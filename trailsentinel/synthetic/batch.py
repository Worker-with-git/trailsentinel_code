from __future__ import annotations

import copy
import dataclasses
import gzip
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .. import labels as labels_pkg
from .. import sessions as d1
from ..features import FEATURES_VERSION
from ..labels import actors, errors
from . import GENERATOR_VERSION
from .catalog import CALLS, call, event_region, iso
from .families import Planned, Template, expand
from .iamsim import CACHE_FILE, SimCache, Simulator, ensure
from .identity import Identity, access_key, iam_user_identity, persona_identity, rand_id, user_identity, uuid4
from .outcomes import decide, needs
from .render import render, request_id
from .visibility import COLLECTED_REGIONS, VISIBLE, visibility
from .world import USER, BaseSession, World

__all__ = ["DATASET", "EVENTS_FILE", "MANIFEST_FILE", "RESERVED", "BatchConfig", "generate", "write_batch",
           "events_bytes", "agent_for", "own_address"]

DATASET = "synthetic"
EVENTS_FILE = "events.json.gz"
MANIFEST_FILE = "manifest.json"
RESERVED = frozenset({CACHE_FILE.parent.name})
EXTERNAL_NETS = ("192.0.2", "198.51.100", "203.0.113")
ATTACKER_AGENTS = {
    "aws-cli": (
        "aws-cli/2.27.41 md/awscrt#0.26.1 ua/2.1 os/linux#6.12.33+kali-amd64 md/arch#x86_64 lang/python#3.13.4 "
        "md/pyimpl#CPython m/E,b cfg/retry-mode#standard md/installer#exe md/distrib#kali.2025 md/prompt#off",
        "aws-cli/2.30.6 md/awscrt#0.27.6 ua/2.1 os/macos#24.6.0 md/arch#arm64 lang/python#3.13.7 md/pyimpl#CPython "
        "m/E,b cfg/retry-mode#standard md/installer#source md/prompt#off",
    ),
    "boto3": (
        "Boto3/1.39.4 md/Botocore#1.39.4 ua/2.1 os/linux#6.8.0-60-generic md/arch#x86_64 lang/python#3.12.3 "
        "md/pyimpl#CPython m/b cfg/retry-mode#legacy Botocore/1.39.4",
        "Boto3/1.40.21 md/Botocore#1.40.21 ua/2.1 os/windows#11 md/arch#amd64 lang/python#3.11.9 md/pyimpl#CPython "
        "cfg/retry-mode#legacy Botocore/1.40.21",
    ),
}
USER_NAMES = ("svc-backup", "ci-deploy", "aws-health", "support-ops", "monitoring-agent", "terraform-runner")
ROLE_NAMES = ("ops-break-glass", "lambda-maintenance", "SupportAccessRole", "OrgAuditAccess")
KEY_NAMES = ("worker", "gpu-node", "xmr", "build-runner")
MISSING_KEYS = ("backup/db-dump.sql.gz", ".env", "config/credentials.json", "dev/secrets.txt",
                "admin/passwords.csv")
PREFIXES = ("", "dev/", "artifacts/", "admin/")
GAP_MARGIN = d1.GAP + timedelta(minutes=1)
ATTEMPTS = 8
NOTES = (
    "исход по симулятору IAM: политики ресурсов для ролей не учитываются (у бакета песочницы — только "
    "DenyInsecureTransport); политики ключей KMS и ресурсов Lambda не моделируются",
    "регионы вне сбора (не us-east-1 и не us-east-2) невидимы — вызовы не выводятся, счёт в invisible",
    "запись отказа в data event S3 — параметр log_denied_data (документация не говорит; кандидат для пилота)",
    "S3: сообщение отказа — «Access Denied» (образцов отказа S3 в own нет); ARN SCP — самый частый в наших отказах",
    "IAM user — продолжение закрепления у инсайдера; права приближены симуляцией роли пользователя",
)

@dataclass(frozen=True)
class BatchConfig:
    name: str
    start: datetime
    end: datetime
    seed: int
    per_mode: int = 3
    families: tuple[str, ...] = ()
    log_denied_data: bool = True
    dev: bool = False

    def to_json(self) -> dict:
        d = dataclasses.asdict(self)
        d.update({"start": iso(self.start), "end": iso(self.end), "families": list(self.families)})
        return d

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> "BatchConfig":
        return cls(d["name"], actors.parse_time(d["start"]), actors.parse_time(d["end"]), int(d["seed"]),
                   int(d["per_mode"]), tuple(d.get("families") or ()), bool(d["log_denied_data"]), bool(d["dev"]))

@dataclass
class Plan:
    sid: str
    family: str
    mode: str
    who: str
    foreign: bool
    client: str
    placement: str
    base: BaseSession | None
    attacker: Identity
    iam_template: Identity
    calls: list[tuple[datetime, Planned]]
    refs: dict
    live: dict[str, int]
    ip: str
    ua: str
    iam_ip: str
    iam_ua: str
    seed: str

def _kebab(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()

def agent_for(ua: str, token: str) -> str:
    if not ua.startswith("aws-cli/"):
        return ua
    c = call(token)
    svc = c.source.split(".", 1)[0]
    op = token.split(":", 1)[1]
    cli_op = "list-objects-v2" if token == "s3.amazonaws.com:ListObjects" else _kebab(op)
    base = re.sub(r"\s*md/command#\S+", "", ua)
    return f"{base} md/command#{'s3api' if svc == 's3' else svc}.{cli_op}"

def _external_ip(rng: random.Random) -> str:
    return f"{rng.choice(EXTERNAL_NETS)}.{rng.randint(10, 250)}"

def _typo(name: str, rng: random.Random, taken: set[str]) -> str:
    for _ in range(20):
        i = rng.randrange(1, max(2, len(name) - 1))
        op = rng.randrange(3)
        cand = (name[:i] + name[i + 1:] if op == 0 else
                name[:i - 1] + name[i] + name[i - 1] + name[i + 1:] if op == 1 else
                name.replace("-", "_", 1) if "-" in name else name + "s")
        if cand != name and cand not in taken:
            return cand
    return name + "-old"

def _direct(e: dict) -> bool:
    ui = e.get("userIdentity") or {}
    ip = e.get("sourceIPAddress") or ""
    return not ui.get("invokedBy") and bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", ip))

def _clean(ua: str) -> str:
    s = (ua or "").strip()
    return s[1:-1].strip() if s.startswith("[") and s.endswith("]") else s

def own_address(world: World, who: str, base_events: list[dict], client: str,
                rng: random.Random) -> tuple[str, str]:
    direct = [e for e in base_events if _direct(e)]
    ip = direct[0]["sourceIPAddress"] if direct else (rng.choice(world.addresses[who][:5])
                                                      if world.addresses.get(who) else _external_ip(rng))
    sdk = [_clean(e.get("userAgent", "")) for e in direct
           if _clean(e.get("userAgent", "")).lower().startswith(("aws-cli/", "boto3/", "botocore/"))]
    ua = sdk[0] if sdk else (world.agents[who][0] if world.agents.get(who) else rng.choice(ATTACKER_AGENTS[client]))
    return ip, ua

def _context(world: World, start: datetime, rng: random.Random) -> tuple[dict, dict, dict[str, int]]:
    sandbox, fn = world.sandbox_bucket(), world.sandbox_function()
    buckets = sorted(world.inventory.buckets)
    live = world.objects_at(start, sandbox)
    zips = sorted(k for k in live if k.endswith(".zip"))
    roles = [{"role": r, "role_path": p} for r, p in sorted(world.roles.items()) if p == "/trailsentinel/"]
    sfx = lambda: f"{rng.getrandbits(16):04x}"
    missing_key = next((k for k in rng.sample(MISSING_KEYS, len(MISSING_KEYS)) if k not in live), "tmp/none.bin")
    trail = sorted(world.inventory.trails)[0] if world.inventory.trails else "trailsentinel-main"
    refs = {
        "sandbox_bucket": sandbox,
        "trail_bucket": next((b for b in buckets if b.startswith("trailsentinel-trail-")), sandbox),
        "ops_bucket": next((b for b in buckets if b.startswith("trailsentinel-ops-")), sandbox),
        "sandbox_function": fn,
        "sandbox_log_group": f"/aws/lambda/{fn}",
        "trail": trail,
        "attacker_user": f"{rng.choice(USER_NAMES)}-{sfx()}",
        "attacker_user_id": rand_id(rng, "AIDA"),
        "attacker_key_id": access_key(rng, "AKIA"),
        "attacker_role": f"{rng.choice(ROLE_NAMES)}-{sfx()}",
        "attacker_role_id": rand_id(rng, "AROA"),
        "statement_id": f"invoke-{rng.getrandbits(32):08x}",
        "code_key": rng.choice(zips) if zips else "artifacts/sandbox-app/build.zip",
        "ami": f"ami-0{rng.getrandbits(64):016x}",
        "key_name": f"{rng.choice(KEY_NAMES)}-{sfx()}",
        "missing_key": missing_key,
        "missing_function": _typo(fn, rng, world.inventory.functions),
        "missing_role": _typo(rng.choice(roles)["role"] if roles else "app-role", rng, world.inventory.roles),
        "missing_log_group": f"/aws/lambda/{_typo(fn, rng, world.inventory.functions)}",
        "missing_trail": _typo(trail, rng, world.inventory.trails | {trail}),
    }
    lists = {"project_roles": roles, "buckets": [{"bucket": b} for b in buckets],
             "sandbox_objects": [{"bucket": sandbox, "key": k, "size": live[k]} for k in sorted(live)],
             "prefixes": [{"bucket": sandbox, "prefix": p} for p in PREFIXES]}
    return refs, lists, live

def _options(t: Template, world: World, mode: str) -> list[str]:
    out: list[str] = []
    for ident in t.identities:
        cands = [USER] if ident == "user" else world.personas() if ident == "persona" else [ident.split(":", 1)[1]]
        out.extend(w for w in cands if w in world.identities and w not in out)
    if mode == "embedded":
        out = [w for w in out if any(s.who == w and len(s.events) >= 2 for s in world.sessions)]
    return out

def _standalone_start(cfg: BatchConfig, own: list[BaseSession], rng: random.Random) -> datetime:
    latest = cfg.end - timedelta(hours=1)
    first_day = cfg.start.replace(hour=0, minute=0, second=0, microsecond=0)
    days = max(1, (latest.date() - first_day.date()).days + 1)
    day = first_day + timedelta(days=rng.randrange(days))
    if own:
        ref = rng.choice(own).start
        t = day + timedelta(hours=ref.hour, minutes=ref.minute, seconds=ref.second + rng.uniform(-3600, 3600))
    else:
        t = day + timedelta(hours=rng.uniform(10, 20))
    return min(max(t, cfg.start), latest)

def _base_identity(base: BaseSession) -> dict:
    key = d1.key_of_event(base.events[0])
    for e in base.events:
        ui = e.get("userIdentity") or {}
        if ui.get("arn") == key and not ui.get("invokedBy"):
            return ui
    return base.events[0]["userIdentity"]

def _kinds(t: Template, world: World, mode: str) -> list[str]:
    return sorted({"user" if w == USER else "persona" for w in _options(t, world, mode)})

def _plan(cfg: BatchConfig, world: World, t: Template, mode: str, i: int, rng: random.Random,
          seed: str, kind: str) -> Plan | None:
    options = [w for w in _options(t, world, mode) if (w == USER) == (kind == "user")]
    if not options:
        return None
    who = rng.choice(options)
    persona = who != USER
    foreign = rng.choice(t.addresses) == "external"
    client = rng.choice(t.clients)
    own = [s for s in world.sessions if s.who == who]
    base, placement = None, "standalone"
    if mode == "standalone":
        start = _standalone_start(cfg, own, rng)
        attacker = (persona_identity(world.identities[who], who, start - timedelta(seconds=rng.uniform(2, 20)), rng)
                    if persona else user_identity(world.identities[who],
                                                  start - timedelta(minutes=rng.uniform(10, 180)), rng))
    else:
        base = rng.choice([s for s in own if len(s.events) >= 2])
        base_ui = _base_identity(base)
        created_raw = ((base_ui.get("sessionContext") or {}).get("attributes") or {}).get("creationDate")
        created = actors.parse_time(created_raw) if created_raw else base.start
        attacker = (persona_identity(base_ui, who, created, rng) if persona else user_identity(base_ui, created, rng))
        times = [actors.parse_time(e["eventTime"]) for e in base.events]
        room = times[-1] + timedelta(minutes=25)
        if attacker.expires is not None:
            room = min(room, attacker.expires)
        placement = rng.choice(("inside", "after"))
        if placement == "after" and (room - times[-1]).total_seconds() > 10:
            start = times[-1] + timedelta(seconds=rng.uniform(5, (room - times[-1]).total_seconds()))
        else:
            placement = "inside"
            start = times[rng.randrange(0, len(times) - 1)] + timedelta(seconds=rng.uniform(1, 20))
    refs, lists, live = _context(world, start, rng)
    planned = expand(t, lists, refs, rng)
    calls, tcur = [], start
    for k, pl in enumerate(planned):
        if k:
            lo, hi = pl.pause or t.pace
            tcur += timedelta(seconds=rng.uniform(lo, hi))
        calls.append((tcur, pl))
    if foreign:
        ip, ua = _external_ip(rng), rng.choice(ATTACKER_AGENTS[client])
    else:
        ip, ua = own_address(world, who, base.events if base else [], client, rng)
    iam_client = rng.choice(t.clients)
    iam_template = iam_user_identity(world.account, refs["attacker_user"], refs["attacker_user_id"],
                                     refs["attacker_key_id"], start, world.principals[USER])
    return Plan(f"{t.family}/{mode}/{i}", t.family, mode, who, foreign, client, placement, base, attacker,
                iam_template, calls, refs, live, ip, ua, _external_ip(rng), rng.choice(ATTACKER_AGENTS[iam_client]),
                seed)

def _spans(p: Plan) -> dict[str, tuple[datetime, datetime]]:
    times = [t for t, pl in p.calls if pl.as_ is None]
    if p.base is not None:
        times += [p.base.start, p.base.end]
    out = {p.attacker.key: (min(times), max(times))} if times else {}
    iam_times = [t for t, pl in p.calls if pl.as_ == "iam_user"]
    if iam_times:
        out[p.iam_template.key] = (min(iam_times), max(iam_times))
    return out

def _conflicts(p: Plan, taken: Mapping[str, list[tuple[datetime, datetime]]]) -> bool:
    for key, (a, b) in _spans(p).items():
        for c, d in taken.get(key, ()):
            if a <= d + GAP_MARGIN and c <= b + GAP_MARGIN:
                return True
    return False

def _needs(p: Plan, world: World) -> list[tuple[str, str, str, str]]:
    out = []
    for _, pl in p.calls:
        c = call(pl.token)
        region = event_region(c, pl.client_region, pl.args)
        if region not in COLLECTED_REGIONS:
            continue
        who = p.iam_template if pl.as_ == "iam_user" else p.attacker
        out.extend(needs(c, pl.args, who, region, world.account))
    return out

def _copy_session(base: BaseSession, attacker: Identity, rng: random.Random) -> list[dict]:
    key = d1.key_of_event(base.events[0])
    persona = attacker.kind == "persona"
    keys: dict[str, str] = {}
    out = []
    for e0 in base.events:
        e = copy.deepcopy(e0)
        ui = e.get("userIdentity") or {}
        if ui.get("arn") == key:
            if persona:
                ui["arn"] = attacker.arn
                ui["principalId"] = attacker.user_identity["principalId"]
            old = ui.get("accessKeyId")
            if old:
                if old not in keys:
                    keys[old] = attacker.user_identity["accessKeyId"] if persona else access_key(rng, "ASIA")
                ui["accessKeyId"] = keys[old]
        old_rid = e.get("requestID")
        e["eventID"] = uuid4(rng)
        if old_rid:
            e["requestID"] = request_id(None, rng, like=old_rid)
        resp = e.get("responseElements")
        if isinstance(resp, dict) and old_rid and resp.get("requestId") == old_rid:
            resp["requestId"] = e["requestID"]
        e.pop("sharedEventID", None)
        out.append(e)
    return out

def _run(p: Plan, cfg: BatchConfig, world: World, cache: SimCache) -> tuple[list[dict], dict]:
    rng = random.Random(p.seed + ":run")
    inv = copy.deepcopy(world.inventory)
    inv.objects = {world.sandbox_bucket(): set(p.live)}
    copied = _copy_session(p.base, p.attacker, rng) if p.base is not None else []
    records = list(copied)
    malicious: list[str] = []
    iam: Identity | None = None
    invisible, dropped, results, sources = Counter(), Counter(), Counter(), Counter()
    for t, pl in p.calls:
        c = call(pl.token)
        if pl.as_ == "iam_user":
            if iam is None:
                dropped["no-iam-user"] += 1
                continue
            who, ip, ua = iam, p.iam_ip, p.iam_ua
        else:
            who, ip, ua = p.attacker, p.ip, p.ua
        if not who.valid_at(t):
            dropped["expired"] += 1
            continue
        region = event_region(c, pl.client_region, pl.args)
        if region not in COLLECTED_REGIONS:
            invisible["region"] += 1
            continue
        out = decide(c, pl.args, who, region, world.account, cache, inv, dry_run=pl.dry_run, scp_arn=world.scp_arn,
                     rng=rng)
        if pl.only_allowed and not out.ok:
            dropped["not-allowed"] += 1
            continue
        if out.ok:
            inv.apply(c, pl.args)
            if c.name == "CreateAccessKey" and who is p.attacker and pl.args.get("user") == p.refs["attacker_user"]:
                iam = dataclasses.replace(p.iam_template, start=t)
        sample, how = world.samples.for_call(c, rng)
        sources[how] += 1
        e = render(c, pl.args, sample=sample, same_token=(how == "token"), identity_ui=who.user_identity, t=t,
                   client_region=pl.client_region, source_ip=ip, user_agent=agent_for(ua, pl.token), outcome=out,
                   account=world.account, rng=rng)
        vis = visibility(e, world.selectors, cfg.log_denied_data)
        if vis != VISIBLE:
            invisible[vis] += 1
            continue
        records.append(e)
        malicious.append(e["eventID"])
        results[errors.error_class(out.error_code) or "ok"] += 1
    bad = set(malicious)
    attack_times = [actors.parse_time(e["eventTime"]) for e in records if e["eventID"] in bad]
    entry = {
        "id": p.sid, "family": p.family, "mode": p.mode, "placement": p.placement,
        "identity": {"kind": p.attacker.kind, "name": p.who, "principal": p.attacker.principal_arn,
                     "arn": p.attacker.arn},
        "iam_user": iam.arn if iam is not None else None,
        "address": "external" if p.foreign else "own", "client": p.client if p.foreign else "own",
        "base_session": p.base.session_id if p.base is not None else None,
        "start": iso(min(attack_times)) if attack_times else None,
        "end": iso(max(attack_times)) if attack_times else None,
        "planned_calls": len(p.calls), "events": sorted(e["eventID"] for e in records),
        "malicious": sorted(malicious), "copied": len(copied),
        "invisible": dict(sorted(invisible.items())), "dropped": dict(sorted(dropped.items())),
        "outcomes": dict(sorted(results.items())), "samples": dict(sorted(sources.items())),
    }
    return records, entry

def _expected_sessions(records: list[dict], scenarios: list[dict]) -> dict:
    by_key: dict[str, list[d1.Item]] = defaultdict(list)
    for e in records:
        by_key[d1.key_of_event(e)].append(d1.Item(actors.parse_time(e["eventTime"]), e["eventID"]))
    built = d1.build(DATASET, by_key)
    of = {item.event_id: s.session_id for s in built for item in s.items}
    owner: dict[str, set[str]] = defaultdict(set)
    for sc in scenarios:
        sc["sessions"] = sorted({of[i] for i in sc["events"]})
        for sid in sc["sessions"]:
            owner[sid].add(sc["id"])
    return {"sessions": len(built), "cross_scenario": sorted(s for s, o in owner.items() if len(o) > 1)}

def _cache_sha(cache: SimCache) -> str:
    return hashlib.sha256(json.dumps(cache.entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def generate(cfg: BatchConfig, world: World, templates: Mapping[str, Template], cache: SimCache,
             sim: Simulator | None = None) -> tuple[list[dict], dict]:
    names = list(cfg.families) or sorted(templates)
    unknown = sorted(set(names) - set(templates))
    if unknown:
        raise ValueError(f"нет шаблонов: {', '.join(unknown)}")
    used = [templates[n] for n in sorted(names) if not cfg.dev or templates[n].in_dev]
    plans: list[Plan] = []
    skipped: list[dict] = []
    taken: dict[str, list[tuple[datetime, datetime]]] = defaultdict(list)
    for t in used:
        for mode in t.modes:
            for i in range(cfg.per_mode):
                plan, reason = None, "no-identity"
                kinds = _kinds(t, world, mode)
                first = random.Random(f"{cfg.seed}:{t.family}:{mode}:{i}:kind").choice(kinds) if kinds else None
                order = [first] * (ATTEMPTS - 2) + ([k for k in kinds if k != first] or [first]) * 2
                for attempt, kind in enumerate(order if kinds else ()):
                    seed = f"{cfg.seed}:{t.family}:{mode}:{i}:{attempt}"
                    p = _plan(cfg, world, t, mode, i, random.Random(seed), seed, kind)
                    if p is None:
                        break
                    if not _conflicts(p, taken):
                        plan = p
                        break
                    reason = "overlap"
                if plan is None:
                    skipped.append({"id": f"{t.family}/{mode}/{i}", "reason": reason})
                    continue
                for key, span in _spans(plan).items():
                    taken[key].append(span)
                plans.append(plan)
    requests = ensure(cache, sim, [n for p in plans for n in _needs(p, world)])
    records: list[dict] = []
    scenarios: list[dict] = []
    for p in plans:
        recs, entry = _run(p, cfg, world, cache)
        records.extend(recs)
        scenarios.append(entry)
    records.sort(key=lambda e: (e["eventTime"], e["eventID"]))
    expected = _expected_sessions(records, scenarios)
    totals = Counter()
    for sc in scenarios:
        totals["events"] += len(sc["events"])
        totals["malicious"] += len(sc["malicious"])
        totals["copied"] += sc["copied"]
        for k, v in sc["invisible"].items():
            totals[f"invisible:{k}"] += v
        for k, v in sc["dropped"].items():
            totals[f"dropped:{k}"] += v
    manifest = {
        "batch": cfg.name, "dataset": DATASET, "generator_version": GENERATOR_VERSION, "config": cfg.to_json(),
        "templates": {t.family: t.sha256 for t in used}, "catalog_calls": len(CALLS),
        "samples": {"until": iso(world.until), "count": len(world.samples.records),
                    "fingerprint": world.samples.fingerprint()},
        "world": {"sessions": len(world.sessions), "personas": world.personas(), "scp_arn": world.scp_arn,
                  "object_operations": len(world.objects)},
        "iam": {"entries": len(cache.entries), "sha256": _cache_sha(cache), "requests_this_run": requests},
        "versions": {"labels": labels_pkg.RULES_VERSION, "sessions": d1.ALGORITHM_VERSION,
                     "features": FEATURES_VERSION},
        "notes": list(NOTES), "scenarios": scenarios, "skipped": skipped,
        "totals": dict(sorted(totals.items())) | {"scenarios": len(scenarios), "records": len(records)},
        "expected_sessions": expected,
    }
    return records, manifest

def events_bytes(records: list[dict]) -> bytes:
    return json.dumps({"Records": records}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

def write_batch(directory: Path, records: list[dict], manifest: dict, overwrite: bool = False) -> Path:
    d = Path(directory)
    if d.exists() and not overwrite:
        raise FileExistsError(f"партия уже есть: {d} (--overwrite — заменить)")
    d.mkdir(parents=True, exist_ok=True)
    raw = events_bytes(records)
    manifest = dict(manifest, events_file=EVENTS_FILE, events_sha256=hashlib.sha256(raw).hexdigest(),
                    created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    with open(d / EVENTS_FILE, "wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
        gz.write(raw)
    (d / MANIFEST_FILE).write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=1) + "\n",
                                   encoding="utf-8")
    return d
