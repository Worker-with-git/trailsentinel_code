from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

import numpy as np
from sqlalchemy import text
from sqlalchemy.engine import Connection

from .. import REPO, T0
from ..labels import actors
from . import FEATURES_VERSION, encode, filters, vocab, weights, windows

__all__ = [
    "FORMAT",
    "PARTS",
    "SliceError",
    "Params",
    "SliceSession",
    "Built",
    "data_horizon",
    "build",
    "write",
    "read",
    "read_vocab",
    "sequences",
    "main",
]

FORMAT = "trailsentinel-slice/1"
PARTS = ("train", "validation", "test")
DATASET = "own"
EH_REGIONS = ("us-east-1", "us-east-2")
HORIZON_MARGIN = timedelta(hours=1)
NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

class SliceError(Exception):
    pass

def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

@dataclass(frozen=True)
class Params:
    t0: datetime
    train_end: datetime
    val_end: datetime
    cut: datetime

    def __post_init__(self):
        if not (self.t0 < self.train_end < self.val_end <= self.cut):
            raise SliceError("нужно T0 < train_end < val_end ≤ cut")

    def part_of(self, started: datetime) -> str | None:
        if self.t0 <= started < self.train_end:
            return "train"
        if self.train_end <= started < self.val_end:
            return "validation"
        if self.val_end <= started < self.cut:
            return "test"
        return None

    def to_json(self) -> dict:
        return {"t0": iso(self.t0), "train_end": iso(self.train_end), "val_end": iso(self.val_end),
                "cut": iso(self.cut)}

@dataclass(frozen=True)
class SliceSession:
    session_id: str
    part: str
    group: str
    started_at: str
    ended_at: str
    window: tuple[str, str] | None
    events: tuple[tuple[str, str, str], ...]

    def to_json(self) -> dict:
        return {"session_id": self.session_id, "part": self.part, "group": self.group,
                "started_at": self.started_at, "ended_at": self.ended_at,
                "window": list(self.window) if self.window else None, "events": [list(x) for x in self.events]}

    @classmethod
    def from_json(cls, d: dict) -> "SliceSession":
        w = d.get("window")
        return cls(d["session_id"], d["part"], d["group"], d["started_at"], d["ended_at"],
                   (w[0], w[1]) if w else None, tuple((a, b, c) for a, b, c in d["events"]))

    def human_window(self) -> actors.HumanWindow | None:
        if self.window is None:
            return None
        return actors.HumanWindow(actors.parse_time(self.window[0]), actors.parse_time(self.window[1]), True)

@dataclass
class Built:
    content: dict
    parts: dict[str, list[SliceSession]]
    vocabs: dict[str, vocab.Vocabulary]
    part_texts: dict[str, str]
    info: dict = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return sha256_text(canonical(self.content))

    def manifest(self) -> dict:
        return {"slice_sha256": self.sha256, "info": self.info, "content": self.content}

SESSIONS_SQL = text("""
SELECT s.session_id, s.started_at, s.ended_at, s.end_reason, s.run_session_id, s.human_task_id,
       r.persona, t.window_start, t.window_end, t.window_complete,
       EXISTS (SELECT 1 FROM events e WHERE e.dataset = s.dataset AND e.session_id = s.session_id
               AND e.is_training) AS normal
FROM sessions s
LEFT JOIN generator_runs r ON r.session_id = s.run_session_id
LEFT JOIN human_tasks t ON t.task_id = s.human_task_id
WHERE s.dataset = :dataset AND s.started_at < :cut""")

EVENTS_SQL = text("""
SELECT session_id, seq, event_id, raw, raw_sha256 FROM events
WHERE dataset = :dataset AND session_id = ANY(:ids) ORDER BY session_id, seq""")

RAW_SQL = text("SELECT event_id, raw, raw_sha256 FROM events WHERE dataset = :dataset AND event_id = ANY(:ids)")

def data_horizon(conn: Connection) -> datetime | None:
    ends = [conn.execute(text("SELECT max(window_end) FROM eh_exports WHERE region = :r"), {"r": r}).scalar()
            for r in EH_REGIONS]
    ends.append(conn.execute(text(
        "SELECT max(e.event_time) FROM events e WHERE e.dataset = :d AND EXISTS (SELECT 1 FROM event_sources s "
        "WHERE s.dataset = e.dataset AND s.event_id = e.event_id AND s.source = 'trail-s3')"), {"d": DATASET}).scalar())
    return min(ends) - HORIZON_MARGIN if all(ends) else None

def read_meta(conn: Connection) -> dict:
    return {row.key: row.value for row in conn.execute(text("SELECT key, value FROM meta"))}

def _choose(rows, params: Params, excluded: Counter) -> list[tuple[str, str, dict]]:
    chosen = []
    for r in rows:
        if not r["normal"]:
            continue
        part = params.part_of(r["started_at"])
        if part is None:
            excluded["before_t0"] += 1
        elif r["end_reason"] == "open" or r["ended_at"] > params.cut:
            excluded["not_closed"] += 1
        elif r["persona"] and r["human_task_id"]:
            excluded["two_groups"] += 1
        elif not (r["persona"] or r["human_task_id"]):
            excluded["no_group"] += 1
        elif r["human_task_id"] and (r["window_start"] is None or r["window_end"] is None):
            excluded["no_window"] += 1
        else:
            chosen.append((part, r["persona"] or "human", r))
    return chosen

def _variant_stats(sessions: list[SliceSession], raw: dict[str, dict], variant: str, voc: vocab.Vocabulary,
                   ranges: encode.IpRanges) -> dict:
    allowed = filters.VARIANT_KINDS[variant]
    encoded = [encode.encode([raw[eid] for eid, _, k in s.events if k in allowed], ranges) for s in sessions]
    encoded = [x for x in encoded if len(x)]
    names = [name for name, _ in encode.CATEGORICAL]
    ia, ic = names.index("address"), names.index("client")
    address, client = Counter(), Counter()
    for x in encoded:
        address.update(encode.ADDRESS[c - 1] for c in x.cats[:, ia])
        client.update(encode.CLIENT[c - 1] for c in x.cats[:, ic])
    return {
        "sessions": len(encoded),
        "events": sum(len(x) for x in encoded),
        "windows": sum(len(windows.starts(len(x))) for x in encoded),
        "max_events": max((len(x) for x in encoded), default=0),
        "unk_events": sum(1 for x in encoded for t in x.tokens if t not in voc),
        "address": dict(sorted(address.items())),
        "client": dict(sorted(client.items())),
        "finite": bool(all(np.isfinite(x.nums).all() for x in encoded)),
    }

def build(conn: Connection, params: Params, ranges: encode.IpRanges) -> Built:
    horizon = data_horizon(conn)
    if horizon is not None and params.cut > horizon:
        raise SliceError(f"срез {iso(params.cut)} позже горизонта данных {iso(horizon)}: сначала sync и import all")
    meta = read_meta(conn)
    excluded: Counter = Counter()
    rows = conn.execute(SESSIONS_SQL, {"dataset": DATASET, "cut": params.cut}).mappings().all()
    chosen = _choose(rows, params, excluded)
    by_session: dict[str, list[tuple[str, dict, str]]] = defaultdict(list)
    raw: dict[str, dict] = {}
    for row in conn.execute(EVENTS_SQL, {"dataset": DATASET, "ids": [r["session_id"] for _, _, r in chosen]}):
        by_session[row.session_id].append((row.event_id, row.raw, row.raw_sha256))
        raw[row.event_id] = row.raw
    keyed: dict[str, list[tuple[tuple, SliceSession]]] = {p: [] for p in PARTS}
    for part, group, r in chosen:
        window = (actors.HumanWindow(r["window_start"], r["window_end"], bool(r["window_complete"]))
                  if r["human_task_id"] else None)
        events = []
        for event_id, e, sha in by_session[r["session_id"]]:
            if filters.in_window(e, window):
                k = filters.kind(e)
                if k != "excluded":
                    events.append((event_id, sha, k))
        if not events:
            excluded["empty"] += 1
            continue
        s = SliceSession(r["session_id"], part, group, iso(r["started_at"]), iso(r["ended_at"]),
                         (iso(window.start), iso(window.end)) if window else None, tuple(events))
        keyed[part].append(((r["started_at"], r["session_id"]), s))
    parts = {p: [s for _, s in sorted(keyed[p], key=lambda x: x[0])] for p in PARTS}
    texts = {p: "".join(canonical(s.to_json()) + "\n" for s in parts[p]) for p in PARTS}

    train_groups = Counter(s.group for s in parts["train"])
    multipliers = weights.group_multipliers(train_groups) if train_groups else {}
    vocabs, variants = {}, {}
    for v in filters.VARIANTS:
        allowed = filters.VARIANT_KINDS[v]
        voc = vocab.Vocabulary.fit([encode.token(raw[eid]) for eid, _, k in s.events if k in allowed]
                                   for s in parts["train"])
        vocabs[v] = voc
        variants[v] = {"vocab_sha256": voc.sha256(), "vocab_size": len(voc), "rare_train_events": voc.rare_tokens,
                       "parts": {p: _variant_stats(parts[p], raw, v, voc, ranges) for p in PARTS}}

    content = {
        "format": FORMAT,
        "features_version": FEATURES_VERSION,
        "labels_version": meta.get("labels_version"),
        "sessions_algorithm_version": meta.get("sessions_algorithm_version"),
        "meta_t0": meta.get("t0"),
        "params": params.to_json(),
        "window": {"size": windows.SIZE, "step": windows.STEP},
        "vocab_min_count": vocab.MIN_COUNT,
        "dt_cap_s": encode.DT_CAP_S,
        "categories": {name: list(values) for name, values in encode.CATEGORICAL},
        "numeric": list(encode.NUMERIC),
        "ip_ranges": {k: ranges.info.get(k)
                      for k in ("sha256", "size", "createDate", "syncToken", "ipv4_prefixes", "ipv6_prefixes")},
        "excluded": dict(sorted(excluded.items())),
        "parts": {p: {"file": f"parts/{p}.jsonl", "sha256": sha256_text(texts[p]), "sessions": len(parts[p]),
                      "events": sum(len(s.events) for s in parts[p]),
                      "kinds": dict(sorted(Counter(k for s in parts[p] for _, _, k in s.events).items())),
                      "groups": dict(sorted(Counter(s.group for s in parts[p]).items()))}
                  for p in PARTS},
        "weights": {"cap": weights.CAP,
                    "groups": {g: {"sessions": train_groups[g], "multiplier": round(m, 12)}
                               for g, m in multipliers.items()}},
        "variants": variants,
    }
    return Built(content, parts, vocabs, texts, {"horizon": iso(horizon) if horizon else None})

def write(built: Built, out: Path, overwrite: bool = False) -> None:
    if out.exists() and not overwrite:
        raise SliceError(f"срез уже есть: {out} (повтор — --check, замена — --overwrite)")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-", dir=out.parent))
    try:
        (tmp / "parts").mkdir()
        (tmp / "vocab").mkdir()
        for p, t in built.part_texts.items():
            (tmp / "parts" / f"{p}.jsonl").write_text(t, encoding="utf-8")
        for v, voc in built.vocabs.items():
            (tmp / "vocab" / f"{v}.json").write_text(voc.canonical(), encoding="utf-8")
        (tmp / "manifest.json").write_text(
            json.dumps(built.manifest(), indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        if out.exists():
            shutil.rmtree(out)
        tmp.rename(out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise

def read(path: Path, parts_to_read: Sequence[str] = PARTS) -> tuple[dict, dict[str, list[SliceSession]]]:
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    content = manifest["content"]
    if content.get("format") != FORMAT:
        raise SliceError(f"формат среза {content.get('format')}, ожидается {FORMAT}")
    if sha256_text(canonical(content)) != manifest["slice_sha256"]:
        raise SliceError("манифест среза не совпадает со своим sha256")
    parts = {}
    for p in parts_to_read:
        t = (path / content["parts"][p]["file"]).read_text(encoding="utf-8")
        if sha256_text(t) != content["parts"][p]["sha256"]:
            raise SliceError(f"часть {p} не совпадает с манифестом")
        parts[p] = [SliceSession.from_json(json.loads(line)) for line in t.splitlines() if line]
    return manifest, parts

def read_vocab(path: Path, manifest: dict, variant: str) -> vocab.Vocabulary:
    voc = vocab.Vocabulary.from_dict(json.loads((path / "vocab" / f"{variant}.json").read_text(encoding="utf-8")))
    if voc.sha256() != manifest["content"]["variants"][variant]["vocab_sha256"]:
        raise SliceError(f"словарь {variant} не совпадает с манифестом")
    return voc

def sequences(conn: Connection, sessions: Sequence[SliceSession], variant: str,
              ranges: encode.IpRanges, *, exclude_denied: bool = False) -> list[encode.Encoded]:
    if variant not in filters.VARIANT_KINDS:
        raise ValueError(f"неизвестный вариант: {variant}")
    ids = [eid for s in sessions for eid, _, _ in s.events]
    raw = {row.event_id: (row.raw, row.raw_sha256) for row in conn.execute(RAW_SQL, {"dataset": DATASET, "ids": ids})}
    out = []
    for s in sessions:
        events = []
        for eid, sha, k in s.events:
            got = raw.get(eid)
            if got is None or got[1] != sha:
                raise SliceError(f"событие среза пропало или изменилось: {eid}")
            if filters.kind(got[0]) != k:
                raise SliceError(f"вид события изменился: {eid}")
            events.append(got[0])
        selected = filters.select(events, variant)
        if exclude_denied and s.part == "train":
            selected = [e for e in selected if encode.error_value(e) != "denied"]
        out.append(encode.encode(selected, ranges))
    return out

def git_state() -> dict:
    try:
        head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, check=True).stdout.strip() != ""
        return {"commit": head, "dirty": dirty}
    except (OSError, subprocess.CalledProcessError):
        return {"commit": None, "dirty": None}

def _rel(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO))
    except ValueError:
        return str(path)

def summary(built: Built, out: Path) -> dict:
    c = built.content
    return {
        "path": _rel(out),
        "slice_sha256": built.sha256,
        "params": c["params"],
        "horizon": built.info.get("horizon"),
        "ip_ranges": {k: c["ip_ranges"][k] for k in ("createDate", "sha256")},
        "excluded": c["excluded"],
        "parts": {p: {k: c["parts"][p][k] for k in ("sessions", "events", "kinds", "groups")} for p in PARTS},
        "weights": c["weights"],
        "variants": {v: {"vocab_size": d["vocab_size"], "rare_train_events": d["rare_train_events"],
                         "parts": {p: {k: d["parts"][p][k] for k in ("sessions", "events", "windows", "unk_events")}
                                   for p in PARTS}}
                     for v, d in c["variants"].items()},
    }

def main(args: argparse.Namespace) -> int:
    from ..store import db

    def fail(message: str) -> int:
        print(json.dumps({"status": "error", "error": message}, ensure_ascii=False))
        return 1

    if not NAME.match(args.name):
        return fail(f"имя среза — строчные латинские буквы, цифры, точка, дефис, подчёркивание: {args.name}")
    try:
        params = Params(args.t0 or T0, args.train_end, args.val_end, args.cut)
        ranges_path = args.ip_ranges or encode.latest_ip_ranges(args.data_dir)
        ranges = encode.load_ip_ranges(ranges_path)
    except (SliceError, OSError, ValueError, KeyError) as exc:
        return fail(str(exc))
    engine = db.make_engine()
    try:
        with engine.connect() as conn:
            conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
            built = build(conn, params, ranges)
            conn.rollback()
    except SliceError as exc:
        return fail(str(exc))
    finally:
        engine.dispose()
    out = Path(args.data_dir) / "slices" / args.name
    built.info.update({"name": args.name, "created_at": iso(datetime.now(timezone.utc)), **git_state(),
                       "ip_ranges_path": _rel(ranges_path), "numpy": np.__version__})
    report = {"status": "ok", "mode": "check" if args.check else "write", **summary(built, out)}
    if args.check:
        try:
            manifest, _ = read(out)
        except (OSError, SliceError, KeyError, ValueError) as exc:
            report.update({"status": "error", "error": f"сохранённый срез не читается: {exc}"})
            print(json.dumps(report, ensure_ascii=False, indent=1))
            return 1
        same = manifest["slice_sha256"] == built.sha256
        report.update({"stored_sha256": manifest["slice_sha256"], "same": same})
        print(json.dumps(report, ensure_ascii=False, indent=1))
        return 0 if same else 1
    try:
        write(built, out, overwrite=args.overwrite)
    except SliceError as exc:
        report.update({"status": "error", "error": str(exc)})
        print(json.dumps(report, ensure_ascii=False, indent=1))
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0
