from __future__ import annotations

import argparse
import hashlib
import json
import os
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from itertools import groupby
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from ..eventhistory import parse_time
from ..features.slices import iso
from ..ingest import flaws
from ..ingest.cloudtrail import file_digest
from ..labels.errors import error_class
from ..models.rules import SENSITIVE
from ..sessions import ALGORITHM_VERSION
from ..store.db import make_engine

OUTPUT = Path("synthetic/flaws-pool.json")
FORMAT = "trailsentinel-flaws-pool/1"
BUFFER = timedelta(days=7)
DEFENSE = "defense-impairment"
SECRETS = "secret-access"
DEFENSE_SIGNALS = {
    "cloudtrail.amazonaws.com:DeleteTrail", "cloudtrail.amazonaws.com:StopLogging",
    "cloudtrail.amazonaws.com:PutEventSelectors", "ec2.amazonaws.com:DeleteFlowLogs",
    "guardduty.amazonaws.com:DeleteDetector", "config.amazonaws.com:StopConfigurationRecorder",
    "logs.amazonaws.com:DeleteLogGroup",
}
SECRET_SIGNALS = {token for token, entry in SENSITIVE.items() if entry.category == "secrets"} | {
    "ec2.amazonaws.com:GetPasswordData",
}

@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime

    def __post_init__(self):
        if self.start.utcoffset() is None or self.end.utcoffset() is None:
            raise ValueError("границам пула нужен часовой пояс")
        if self.start >= self.end:
            raise ValueError("начало пула должно быть раньше конца")

    @property
    def left(self) -> datetime:
        return self.start - BUFFER

    @property
    def right(self) -> datetime:
        return self.end + BUFFER

    def partition(self, first: datetime, last: datetime) -> str:
        if first >= self.start and last < self.end:
            return "pool"
        if last < self.left or first >= self.right:
            return "holdout"
        return "excluded"

def _json(value) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

def _source(conn, data: Path, download: str) -> tuple[dict, tuple[str, str]]:
    if date.fromisoformat(download).isoformat() != download:
        raise ValueError("ожидается дата скачивания ГГГГ-ММ-ДД")
    directory = data / flaws.FLAWS_DIR / download
    manifest = flaws.load_manifest(directory)
    archive = directory / manifest["file"]
    size, digest = file_digest(archive)
    if (size, digest) != (manifest["size"], manifest["sha256"]):
        raise ValueError("архив не совпал с манифестом скачивания")
    records = conn.execute(text("""
        SELECT path, size, sha256, records, status FROM ingest_files WHERE source = 'flaws'
    """)).all()
    prefix = (directory / flaws.EXTRACTED).relative_to(data).as_posix() + "/"
    imported = {row.path: (row.size, row.sha256) for row in records if row.status == "ok"}
    with tarfile.open(archive, mode="r:") as tar:
        expected = {}
        for member in tar:
            if member.isfile() and member.name.endswith(".json.gz"):
                with tar.extractfile(member) as chunk:
                    expected[prefix + member.name] = (member.size, hashlib.file_digest(chunk, "sha256").hexdigest())
    if not expected or expected != imported or len(imported) != len(records):
        raise ValueError("куски архива не совпали с реестром импорта flaws")
    total = sum(row.records for row in records)
    coverage = manifest["expected"]
    if total != coverage["events"]:
        raise ValueError("число записей в реестре не совпало с манифестом скачивания")
    source = {"download": download, "archive_sha256": digest, "records": total, "chunks": len(records)}
    return source, (coverage["first_day"], coverage["last_day"])

def _participant(row, account: str) -> bool:
    if row.invoked_by or row.account_id != account:
        return False
    if row.identity_type == "IAMUser":
        return row.identity_arn in (f"arn:aws:iam::{account}:user/backup", f"arn:aws:iam::{account}:user/Level6")
    return row.identity_type == "AssumedRole" and row.session_issuer_arn == f"arn:aws:iam::{account}:role/flaws"

def _sequence(rows, account: str) -> dict | None:
    steps = []
    operations = {}
    families = set()
    previous = None
    for row in rows:
        if not _participant(row, account):
            continue
        token = f"{row.event_source}:{row.event_name_base}"
        if token in DEFENSE_SIGNALS:
            families.add(DEFENSE)
        if token in SECRET_SIGNALS:
            families.add(SECRETS)
        delay = 0 if previous is None else (row.event_time - previous).total_seconds()
        previous = row.event_time
        steps.append({"operation": operations.setdefault(token, len(operations) + 1), "delay_seconds": delay,
                      "error_class": error_class(row.error_code), "read_only": row.read_only})
    if len(steps) < 5 or len(operations) < 3:
        return None
    return {"families": sorted(families), "steps": steps}

def build(conn, data: Path, download: str, window: Window) -> dict:
    source, coverage = _source(conn, data, download)
    event_count, first, last = conn.execute(text("""
        SELECT count(*), min(event_time), max(event_time) FROM events WHERE dataset = 'flaws'
    """)).one()
    if first is None or first >= window.left or last < window.right:
        raise ValueError("для двух буферов нужны данные по обе стороны пула")
    actual = (first.astimezone(timezone.utc).date().isoformat(), last.astimezone(timezone.utc).date().isoformat())
    if actual != coverage:
        raise ValueError("диапазон событий в БД не совпал с манифестом скачивания")

    counts = {name: {"sessions": 0, "events": 0} for name in ("pool", "holdout", "excluded")}
    pool = {}
    for row in conn.execute(text("""
        SELECT session_id, started_at, ended_at, events, algorithm_version
        FROM sessions WHERE dataset = 'flaws' ORDER BY session_id COLLATE "C"
    """)):
        if row.algorithm_version != ALGORITHM_VERSION or row.started_at > row.ended_at or row.events < 1:
            raise ValueError("некорректные границы, число событий или версия сессии D1")
        part = window.partition(row.started_at, row.ended_at)
        counts[part]["sessions"] += 1
        counts[part]["events"] += row.events
        if part == "pool":
            pool[row.session_id] = row
    total = sum(part["sessions"] for part in counts.values())
    if sum(part["events"] for part in counts.values()) != event_count:
        raise ValueError("число событий D1 не совпало с числом событий flaws")
    if not total or not 0.05 <= len(pool) / total <= 0.10:
        raise ValueError("пул должен включать от 5 до 10 % сессий D1")

    accounts = conn.execute(text("""
        SELECT DISTINCT account_id FROM events WHERE dataset = 'flaws' AND identity_type = 'IAMUser'
        AND identity_arn = :prefix || account_id || :suffix
    """), {"prefix": "arn:aws:iam::", "suffix": ":user/Level6"}).scalars().all()
    if len(accounts) != 1:
        raise ValueError("аккаунт документированных учебных субъектов не определён однозначно")

    event_ids = {}
    sequences = []
    query = text("""
        SELECT session_id, seq, event_id, event_time, event_source, event_name_base, read_only, error_code,
               identity_type, identity_arn, account_id, session_issuer_arn, invoked_by
        FROM events WHERE dataset = 'flaws' AND session_id = ANY(:sessions)
        ORDER BY session_id COLLATE "C", seq
    """)
    with conn.execute(query, {"sessions": list(pool)}, execution_options={"yield_per": 2000}) as result:
        for session_id, group in groupby(result, key=lambda row: row.session_id):
            rows = list(group)
            session = pool[session_id]
            if (len(rows) != session.events or any(row.seq != i for i, row in enumerate(rows, 1))
                    or rows[0].event_time != session.started_at or rows[-1].event_time != session.ended_at
                    or any(a.event_time > b.event_time for a, b in zip(rows, rows[1:]))):
                raise ValueError("границы событий или порядок seq не совпали с сессией D1")
            event_ids[session_id] = [row.event_id for row in rows]
            sequence = _sequence(rows, accounts[0])
            if sequence is not None:
                sequences.append({"session_id": session_id, **sequence})
    if event_ids.keys() != pool.keys():
        raise ValueError("в БД не найдены события всех сессий пула")
    families = Counter(family for sequence in sequences for family in sequence["families"])
    return {"format": FORMAT, "source": source, "d1_version": ALGORITHM_VERSION,
            "window": {"start": iso(window.start), "end": iso(window.end),
                       "holdout_before": iso(window.left), "holdout_from": iso(window.right)},
            "counts": counts, "pool_event_ids_by_session": event_ids, "sequences": sequences,
            "family_counts": dict(families)}

def main(args) -> int:
    out = args.data_dir / OUTPUT
    try:
        if args.check:
            if any((args.download, args.start, args.end)):
                raise ValueError("--check берёт дату скачивания и границы из сохранённого манифеста")
            saved = out.read_bytes()
            previous = json.loads(saved)
            if previous["format"] != FORMAT:
                raise ValueError("неподдерживаемый формат манифеста")
            download = previous["source"]["download"]
            window = Window(parse_time(previous["window"]["start"]), parse_time(previous["window"]["end"]))
        else:
            if not all((args.download, args.start, args.end)):
                raise ValueError("для сборки обязательны --download, --start и --end")
            if out.exists():
                raise FileExistsError(f"манифест уже есть: {out}")
            download = args.download
            window = Window(args.start, args.end)
        engine = make_engine()
        try:
            with engine.connect() as conn:
                conn.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                manifest = build(conn, args.data_dir, download, window)
        finally:
            engine.dispose()
        content = _json(manifest)
        same = not args.check or saved == content
        if not args.check:
            out.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=out.parent) as temp:
                pending = Path(temp) / out.name
                pending.write_bytes(content)
                pending.chmod(0o600)
                os.link(pending, out)
        report = {"status": "ok" if same else "mismatch", "sha256": hashlib.sha256(content).hexdigest(),
                  "counts": manifest["counts"], "sequences": len(manifest["sequences"]),
                  "families": manifest["family_counts"]}
    except SQLAlchemyError as exc:
        report = {"status": "error", "error": f"PostgreSQL: {type(exc).__name__}"}
        same = False
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, argparse.ArgumentTypeError, tarfile.TarError) as exc:
        report = {"status": "error", "error": str(exc)}
        same = False
    print(_json(report).decode("utf-8"), end="")
    return 0 if same else 1
