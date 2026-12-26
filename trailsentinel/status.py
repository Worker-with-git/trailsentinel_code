from __future__ import annotations

import argparse
import json
import subprocess
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median

from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from . import T0, archive
from . import eventhistory as eh
from .labels import RULES_VERSION, training
from .sessions import ALGORITHM_VERSION

STATUS_VERSION = 1
OWN = "own"
TRAIL = "trail-s3"
EH_USE2 = "event-history:us-east-2"
UNKNOWN = "unknown"
EH_MAX_AGE = timedelta(days=3)
NO_JOURNAL_CHECK = timedelta(days=2)
PILOT_SESSION = r"^persona-[a-z0-9-]+-pilot-[0-9]{8}T[0-9]{4}Z$"
REVIEWED_NO_JOURNAL_SESSIONS: dict[str, str] = {
    "persona-analyst-20261202T145228Z-1dc3b3": "оборвавшийся запуск раннера ноутбука 02.12 (маркер без status)",
}
TRAIL_MARGIN = timedelta(minutes=15)
HORIZON_MARGIN = timedelta(hours=1)
SDK_WINDOW = timedelta(days=7)
LIST_LIMIT = 20
TIMER_UNIT = "trailsentinel-sync.timer"
SERVICE_UNIT = "trailsentinel-sync.service"
TIMER_PROPS = ("Id", "ActiveState", "UnitFileState", "LastTriggerUSec", "NextElapseUSecRealtime", "Result",
               "ExecMainStatus")

def iso(dt: datetime | None) -> str | None:
    return eh.iso(dt) if dt else None

def hours(td: timedelta) -> float:
    return round(td.total_seconds() / 3600, 1)

def days(td: timedelta) -> float:
    return round(td.total_seconds() / 86400, 1)

def opt_time(value) -> datetime | None:
    try:
        return eh.parse_time(value) if isinstance(value, str) and value else None
    except (ValueError, argparse.ArgumentTypeError):
        return None

def q(conn, sql: str, **params) -> list:
    return conn.execute(text(sql), params).mappings().all()

def one(conn, sql: str, **params):
    return conn.execute(text(sql), params).scalar_one()

def hour_ranges(counts: list[tuple[datetime, int]]) -> list[list[str]]:
    out: list[list[datetime]] = []
    for h, n in counts:
        if n:
            continue
        if out and out[-1][1] == h:
            out[-1][1] = h + timedelta(hours=1)
        else:
            out.append([h, h + timedelta(hours=1)])
    return [[iso(a), iso(b)] for a, b in out]

def eh_runs(data_dir: Path, region: str) -> tuple[list[dict], int, int]:
    root = data_dir / "raw" / "event-history" / region
    runs: list[dict] = []
    bad = partial = 0
    if not root.is_dir():
        return runs, bad, partial
    for run_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if run_dir.name.endswith(".partial"):
            partial += 1
            continue
        try:
            m = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            runs.append({"run_id": run_dir.name, "start": eh.parse_time(m["window"]["start"]),
                         "end": eh.parse_time(m["window"]["end"]), "started_at": opt_time(m.get("started_at"))})
        except (OSError, ValueError, KeyError, TypeError, argparse.ArgumentTypeError):
            bad += 1
    return runs, bad, partial

def region_coverage(runs: list[dict], now: datetime) -> dict:
    windows = [(r["start"], r["end"]) for r in runs]
    until = max((end for _, end in windows), default=None)
    oldest = eh.first_uncovered(windows, T0)
    return {
        "runs": len(runs),
        "from": iso(min(start for start, _ in windows)) if windows else None,
        "covered_until": iso(until),
        "age_hours": hours(now - until) if until else None,
        "gaps_since_t0": [[iso(a), iso(b)] for a, b in eh.gaps(windows, T0, until)] if until and until > T0 else [],
        "oldest_uncovered": iso(oldest),
        "days_left": days(oldest + eh.RETENTION - now),
        "future_windows": [r["run_id"] for r in runs if r["started_at"] and r["end"] > r["started_at"]],
    }

def event_history_status(data_dir: Path, now: datetime, warn: list[str]) -> dict:
    out: dict = {}
    for region in eh.REGIONS:
        runs, bad, partial = eh_runs(data_dir, region)
        r = region_coverage(runs, now)
        r.update(unreadable=bad, partial=partial)
        out[region] = r
        name = f"Event History {region}"
        if not runs:
            warn.append(f"{name}: выгрузок нет")
            continue
        if r["gaps_since_t0"]:
            warn.append(f"{name}: разрывы с T0 — " + ", ".join(f"{a} … {b}" for a, b in r["gaps_since_t0"]))
        if now - eh.parse_time(r["covered_until"]) > EH_MAX_AGE:
            warn.append(f"{name}: последней выгрузке больше 3 дней (покрыто до {r['covered_until']}), "
                        f"до потери {r['days_left']} дн.")
        if r["future_windows"]:
            warn.append(f"{name}: окна кончаются позже начала своей выгрузки — возможен скрытый разрыв: "
                        + ", ".join(r["future_windows"]))
        if bad:
            warn.append(f"{name}: нечитаемых manifest.json — {bad}")
    return out

SQL_DATASETS = """
    SELECT dataset, count(*) AS events, min(event_time) AS first, max(event_time) AS last,
           count(*) FILTER (WHERE NOT coalesce(management_event, event_category = 'Management', true)) AS data_events,
           count(*) FILTER (WHERE is_training) AS training,
           count(*) FILTER (WHERE is_training IS NULL) AS unlabeled,
           count(*) FILTER (WHERE labels_version IS DISTINCT FROM :v) AS other_version,
           count(*) FILTER (WHERE error_code IS NOT NULL AND error_class IS NULL) AS errors_without_class,
           count(*) FILTER (WHERE session_id IS NULL) AS without_session,
           count(*) FILTER (WHERE actor_class IS DISTINCT FROM :ext) AS not_external
      FROM events GROUP BY dataset ORDER BY dataset"""
SQL_REGIONS = """
    SELECT dataset, coalesce(aws_region, '') AS region, count(*) AS n
      FROM events WHERE dataset = :own GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2"""
SQL_SOURCES = """
    SELECT source, count(DISTINCT event_id) AS events, count(*) AS rows
      FROM event_sources WHERE dataset = :own GROUP BY source ORDER BY source"""
SQL_EXT_SOURCES = """
    WITH g AS (SELECT event_id, count(*) AS n FROM event_sources WHERE dataset = :ds GROUP BY event_id),
         t AS (SELECT count(*) AS events, coalesce(sum(n), 0) AS rows, count(*) FILTER (WHERE n > 1) AS multi,
                      array_agg(event_id) FILTER (WHERE n > 1) AS ids FROM g)
    SELECT t.events, t.rows, t.multi,
           (SELECT count(*) FROM (SELECT s.event_id FROM event_sources s
                                   WHERE s.dataset = :ds AND s.event_id = ANY(t.ids) GROUP BY s.event_id
                                  HAVING min(s.content_sha256) <> max(s.content_sha256)) d) AS divergent
      FROM t"""
SQL_COMBOS = """
    SELECT combo, count(*) AS n FROM (
        SELECT string_agg(DISTINCT source, ' + ' ORDER BY source) AS combo
          FROM event_sources WHERE dataset = :own GROUP BY dataset, event_id) x
     GROUP BY combo ORDER BY n DESC, combo"""
SQL_DIVERGENT = """
    SELECT count(*) FROM (
        SELECT DISTINCT s.dataset, s.event_id FROM event_sources s JOIN events e USING (dataset, event_id)
         WHERE s.dataset = :own AND s.content_sha256 <> e.raw_sha256) x"""
SQL_NO_SOURCE = """
    SELECT count(*) FROM events e
     WHERE e.dataset = :own
       AND NOT EXISTS (SELECT 1 FROM event_sources s WHERE s.dataset = e.dataset AND s.event_id = e.event_id)"""
SQL_FILES = """
    SELECT source, count(*) AS files, count(*) FILTER (WHERE status <> 'ok') AS errors,
           max(imported_at) AS last_imported
      FROM ingest_files GROUP BY source ORDER BY source"""

def events_status(conn, warn: list[str]) -> tuple[dict, dict]:
    counters = {r["dataset"]: dict(r) for r in q(conn, SQL_DATASETS, v=RULES_VERSION, ext=training.EXTERNAL_CLASS)}
    sources = {r["source"]: {"events": r["events"], "rows": r["rows"]} for r in q(conn, SQL_SOURCES, own=OWN)}
    for ds in (ds for ds in counters if ds != OWN):
        r = q(conn, SQL_EXT_SOURCES, ds=ds)[0]
        sources[ds] = {"events": r["events"], "rows": int(r["rows"])}
        counters[ds].update(source_events=r["events"], source_rows=int(r["rows"]), multi_source=r["multi"],
                            divergent=r["divergent"])
    out = {
        "datasets": {ds: {"events": c["events"], "data_events": c["data_events"],
                          "first": iso(c["first"]), "last": iso(c["last"])} for ds, c in counters.items()},
        "regions": {},
        "sources": sources,
        "combinations": {r["combo"]: r["n"] for r in q(conn, SQL_COMBOS, own=OWN)},
        "divergent": one(conn, SQL_DIVERGENT, own=OWN),
        "without_source": one(conn, SQL_NO_SOURCE, own=OWN),
        "files": {r["source"]: {"files": r["files"], "errors": r["errors"],
                                "last_imported": iso(r["last_imported"])} for r in q(conn, SQL_FILES)},
    }
    for r in q(conn, SQL_REGIONS, own=OWN):
        out["regions"].setdefault(r["dataset"], {})[r["region"]] = r["n"]
    if out["divergent"]:
        warn.append(f"расхождения содержимого между источниками: {out['divergent']} событий (D4)")
    if out["without_source"]:
        warn.append(f"событий без источника: {out['without_source']}")
    errors = sum(f["errors"] for f in out["files"].values())
    if errors:
        warn.append(f"нечитаемых файлов в реестре импорта: {errors}")
    return out, counters

def imports_status(conn, data_dir: Path, warn: list[str]) -> dict:
    from .ingest import cloudtrail as ict
    from .ingest import flaws as ifl
    from .ingest import journals as ijr
    from .ingest import synthetic as isy

    registry = {r["path"]: (r["size"], r["status"])
                for r in q(conn, "SELECT path, size, status FROM ingest_files WHERE source <> :syn", syn=isy.SOURCE)}
    items = [(i.source, i.path, i.rel) for i in ict.trail_files(data_dir) + ict.event_history_files(data_dir)]
    items += [(i.source, i.path, i.rel) for i in ijr.find_files(data_dir)]
    items += [(i.source, i.path, i.rel) for i in ifl.chunk_files(data_dir)]
    by_source: dict[str, Counter] = {}
    examples: list[str] = []
    for source, path, rel in items:
        c = by_source.setdefault(source, Counter())
        c["files"] += 1
        known = registry.get(rel)
        try:
            size = path.stat().st_size
        except OSError:
            size = None
        if known is None:
            c["new"] += 1
        elif known[0] != size:
            c["changed"] += 1
        else:
            continue
        if len(examples) < 5:
            examples.append(rel)
    on_disk = {rel for _, _, rel in items}
    out = {
        "sources": {s: {"files": c["files"], "new": c["new"], "changed": c["changed"]}
                    for s, c in sorted(by_source.items())},
        "missing_on_disk": sum(1 for path in registry if path not in on_disk),
        "examples": examples,
    }
    pending = sum(c["new"] + c["changed"] for c in by_source.values())
    out["pending"] = pending
    out["flaws_not_extracted"] = [d.relative_to(data_dir).as_posix() for d in ifl.dataset_dirs(data_dir)
                                  if not (d / ifl.EXTRACTED).is_dir()]
    if pending:
        warn.append(f"не импортировано файлов: {pending} (новых и изменившихся) — нужен `import all`")
    if out["flaws_not_extracted"]:
        warn.append("flaws.cloud не распакован: " + ", ".join(out["flaws_not_extracted"]) + " — нужен `import flaws`")
    return out

def eh_db_windows(conn) -> dict[str, list[tuple[datetime, datetime]]]:
    out: dict[str, list] = {region: [] for region in eh.REGIONS}
    for r in q(conn, "SELECT region, window_start, window_end FROM eh_exports ORDER BY region, window_start"):
        out.setdefault(r["region"], []).append((r["window_start"], r["window_end"]))
    return out

SQL_TRAIL_FILES = """
    SELECT count(*) AS files, count(*) FILTER (WHERE status <> 'ok') AS errors,
           count(*) FILTER (WHERE status = 'ok' AND last_modified IS NULL) AS without_last_modified,
           min(event_time_min) AS first, max(event_time_max) AS last, max(last_modified) AS last_delivered,
           percentile_cont(0.5) WITHIN GROUP (ORDER BY d) AS p50,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY d) AS p95, max(d) AS dmax
      FROM (SELECT *, extract(epoch FROM last_modified - event_time_max)::float8 / 60 AS d
              FROM ingest_files WHERE source = :trail) f"""
SQL_TRAIL_HOURS = """
    WITH hrs AS (SELECT generate_series(CAST(:h0 AS timestamptz), CAST(:h1 AS timestamptz), interval '1 hour') AS h),
    cnt AS (SELECT date_trunc('hour', e.event_time) AS h, count(DISTINCT e.event_id) AS n
              FROM events e JOIN event_sources s USING (dataset, event_id)
             WHERE s.source = :trail AND e.event_time >= CAST(:h0 AS timestamptz)
               AND e.event_time < CAST(:h1 AS timestamptz) + interval '1 hour'
             GROUP BY 1)
    SELECT hrs.h, coalesce(cnt.n, 0) AS n FROM hrs LEFT JOIN cnt USING (h) ORDER BY hrs.h"""

def trail_status(conn, warn: list[str]) -> dict:
    f = q(conn, SQL_TRAIL_FILES, trail=TRAIL)[0]
    out = {"files": f["files"], "errors": f["errors"], "without_last_modified": f["without_last_modified"],
           "first_event": iso(f["first"]), "last_event": iso(f["last"]), "last_delivered": iso(f["last_delivered"]),
           "delivery_minutes": {"p50": None if f["p50"] is None else round(f["p50"], 1),
                                "p95": None if f["p95"] is None else round(f["p95"], 1),
                                "max": None if f["dmax"] is None else round(f["dmax"], 1)},
           "hours": {"checked": 0, "empty": 0, "empty_ranges": [], "min": None, "median": None}}
    if f["last"] is None:
        return out
    h0 = T0.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    h1 = f["last"].replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    if h1 >= h0:
        counts = [(r["h"], r["n"]) for r in q(conn, SQL_TRAIL_HOURS, h0=h0, h1=h1, trail=TRAIL)]
        values = [n for _, n in counts]
        out["hours"] = {"checked": len(counts), "empty": values.count(0), "empty_ranges": hour_ranges(counts),
                        "min": min(values), "median": median(values)}
        if out["hours"]["empty"]:
            warn.append(f"trail: часов без событий после T0 — {out['hours']['empty']}: "
                        + ", ".join(f"{a} … {b}" for a, b in out["hours"]["empty_ranges"][:5]))
    return out

SQL_RECONCILE = """
    SELECT e.event_time, bool_or(s.source = :trail) AS in_trail, bool_or(s.source = :eh) AS in_eh
      FROM events e JOIN event_sources s USING (dataset, event_id)
     WHERE e.dataset = :own AND s.source IN (:trail, :eh)
       AND coalesce(e.management_event, e.event_category = 'Management', true)
     GROUP BY e.dataset, e.event_id, e.event_time"""

def reconcile(rows, windows, trail_first: datetime | None, trail_end: datetime | None) -> dict:
    merged = eh.merge_windows(windows)
    starts = [s for s, _ in merged]
    last_end = merged[-1][1] if merged else None

    def in_windows(t: datetime) -> bool:
        i = bisect_right(starts, t) - 1
        return i >= 0 and t <= merged[i][1]

    by_day: dict[str, Counter] = {}
    outside = {"before_trail": Counter(), "tail": Counter(), "eh_gap": Counter()}
    for t, in_trail, in_eh in rows:
        kind = "both" if in_trail and in_eh else ("trail_only" if in_trail else "eh_only")
        if trail_first is not None and trail_first <= t <= trail_end and in_windows(t):
            by_day.setdefault(t.astimezone(timezone.utc).date().isoformat(), Counter())[kind] += 1
        elif trail_first is None or t < trail_first:
            outside["before_trail"][kind] += 1
        elif t > trail_end or last_end is None or t > last_end:
            outside["tail"][kind] += 1
        else:
            outside["eh_gap"][kind] += 1
    kinds = ("both", "trail_only", "eh_only")
    total = Counter()
    for c in by_day.values():
        total.update(c)
    return {
        "overlap": {k: total[k] for k in kinds},
        "days": [{"day": d, **{k: c[k] for k in kinds}} for d, c in sorted(by_day.items())],
        "outside": {name: {k: c[k] for k in kinds} for name, c in outside.items()},
    }

def reconcile_status(conn, trail: dict, windows, warn: list[str]) -> dict:
    trail_first = opt_time(trail["first_event"])
    trail_end = opt_time(trail["last_event"]) - TRAIL_MARGIN if trail["last_event"] else None
    rows = [(r["event_time"], r["in_trail"], r["in_eh"])
            for r in q(conn, SQL_RECONCILE, trail=TRAIL, eh=EH_USE2, own=OWN)]
    out = {"trail_from": iso(trail_first), "trail_until": iso(trail_end),
           "eh_until": iso(max((end for _, end in windows), default=None)),
           **reconcile(rows, windows, trail_first, trail_end)}
    o = out["overlap"]
    if o["trail_only"] or o["eh_only"]:
        bad = [d["day"] for d in out["days"] if d["trail_only"] or d["eh_only"]]
        warn.append(f"Event History us-east-2 ↔ trail: на пересечении только в trail {o['trail_only']}, "
                    f"только в Event History {o['eh_only']} (дни: {', '.join(bad[:7])})")
    return out

def labels_status(conn, now: datetime, counters: dict, warn: list[str]) -> dict:
    meta = {r["key"]: r["value"] for r in q(conn, "SELECT key, value FROM meta")}
    out: dict = {"phases": {}, "classes": {}, "training": {}, "errors": {}}
    for r in q(conn, "SELECT dataset, coalesce(phase, '') AS k, count(*) AS n FROM events WHERE dataset = :own "
                     "GROUP BY 1, 2 ORDER BY 1, 3 DESC", own=OWN):
        out["phases"].setdefault(r["dataset"], {})[r["k"]] = r["n"]
    for r in q(conn, "SELECT dataset, coalesce(actor_class, '') AS k, count(*) AS n, "
                     "count(*) FILTER (WHERE is_training) AS training FROM events WHERE dataset = :own "
                     "GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2", own=OWN):
        out["classes"].setdefault(r["dataset"], {})[r["k"]] = {"events": r["n"], "training": r["training"]}
    for r in q(conn, "SELECT dataset, CASE WHEN is_training THEN 'training' WHEN is_training IS NULL THEN 'unlabeled' "
                     "ELSE coalesce(exclude_reason, '') END AS k, count(*) AS n FROM events WHERE dataset = :own "
                     "GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2", own=OWN):
        out["training"].setdefault(r["dataset"], {})[r["k"]] = r["n"]
    for r in q(conn, "SELECT dataset, error_class AS k, count(*) AS n, count(*) FILTER (WHERE is_training) AS training "
                     "FROM events WHERE dataset = :own AND error_class IS NOT NULL GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2",
               own=OWN):
        out["errors"].setdefault(r["dataset"], {})[r["k"]] = {"events": r["n"], "training": r["training"]}
    unknown = q(conn, "SELECT event_id, event_time, event_source, event_name, identity_type, identity_arn, invoked_by "
                      "FROM events WHERE dataset = :own AND actor_class = :u ORDER BY event_time, event_id LIMIT :lim",
                own=OWN, u=UNKNOWN, lim=LIST_LIMIT)
    reviewed_ids = sorted(REVIEWED_NO_JOURNAL_SESSIONS)
    nrj = q(conn, "SELECT event_id, event_time, event_name, role_session_name FROM events "
                  "WHERE dataset = :own AND exclude_reason = :r AND coalesce(role_session_name, '') !~ :p "
                  "AND NOT (coalesce(role_session_name, '') = ANY(CAST(:rev AS text[]))) "
                  "ORDER BY event_time, event_id LIMIT :lim",
            own=OWN, r=training.REASON_NO_JOURNAL, p=PILOT_SESSION, rev=reviewed_ids, lim=LIST_LIMIT)
    pilot = q(conn, "SELECT role_session_name AS session, count(*) AS n, min(event_time) AS first FROM events "
                    "WHERE dataset = :own AND exclude_reason = :r AND role_session_name ~ :p GROUP BY 1 ORDER BY 3, 1",
              own=OWN, r=training.REASON_NO_JOURNAL, p=PILOT_SESSION)
    reviewed = q(conn, "SELECT role_session_name AS session, count(*) AS n, min(event_time) AS first FROM events "
                       "WHERE dataset = :own AND exclude_reason = :r AND role_session_name = ANY(CAST(:rev AS text[])) "
                       "GROUP BY 1 ORDER BY 3, 1",
                 own=OWN, r=training.REASON_NO_JOURNAL, rev=reviewed_ids)
    cutoff = now - NO_JOURNAL_CHECK
    out.update({
        "unknown": one(conn, "SELECT count(*) FROM events WHERE dataset = :own AND actor_class = :u", own=OWN,
                       u=UNKNOWN),
        "unknown_list": [{"event_id": r["event_id"], "time": iso(r["event_time"]), "source": r["event_source"],
                          "name": r["event_name"], "identity_type": r["identity_type"], "arn": r["identity_arn"],
                          "invoked_by": r["invoked_by"]} for r in unknown],
        "no_run_journal": one(conn, "SELECT count(*) FROM events WHERE dataset = :own AND exclude_reason = :r",
                              own=OWN, r=training.REASON_NO_JOURNAL),
        "no_run_journal_old": one(conn, "SELECT count(*) FROM events WHERE dataset = :own AND exclude_reason = :r "
                                        "AND event_time < :c AND coalesce(role_session_name, '') !~ :p "
                                        "AND NOT (coalesce(role_session_name, '') = ANY(CAST(:rev AS text[])))",
                                  own=OWN, r=training.REASON_NO_JOURNAL, c=cutoff, p=PILOT_SESSION, rev=reviewed_ids),
        "no_run_journal_pilot": sum(r["n"] for r in pilot),
        "pilot_sessions": [{"session": r["session"], "events": r["n"], "first": iso(r["first"])} for r in pilot],
        "no_run_journal_reviewed": sum(r["n"] for r in reviewed),
        "reviewed_no_journal_sessions": [
            {"session": r["session"], "events": r["n"], "first": iso(r["first"]),
             "reason": REVIEWED_NO_JOURNAL_SESSIONS.get(r["session"], "")} for r in reviewed
        ],
        "no_run_journal_list": [{"event_id": r["event_id"], "time": iso(r["event_time"]), "name": r["event_name"],
                                 "role_session_name": r["role_session_name"]} for r in nrj],
        "unlabeled": sum(c["unlabeled"] for c in counters.values()),
        "errors_without_class": sum(c["errors_without_class"] for c in counters.values()),
        "other_version": sum(c["other_version"] for c in counters.values()),
        "external_in_training": sum(c["training"] for ds, c in counters.items() if ds != OWN),
        "rules_version": RULES_VERSION,
        "meta": {"t0": meta.get("t0"), "labels_version": meta.get("labels_version")},
    })
    if out["unlabeled"] or out["other_version"] or out["errors_without_class"]:
        warn.append(f"метки устарели: без меток {out['unlabeled']}, другой версии правил {out['other_version']}, "
                    f"ошибок без класса {out['errors_without_class']} — нужен `import labels`")
    if meta and (meta.get("t0") != eh.iso(T0) or meta.get("labels_version") != RULES_VERSION):
        warn.append(f"meta: t0 {meta.get('t0')}, версия правил {meta.get('labels_version')} — в коде {eh.iso(T0)} "
                    f"и {RULES_VERSION}")
    if out["unknown"]:
        warn.append(f"класс unknown: {out['unknown']} событий — разобрать")
    if out["no_run_journal_old"]:
        warn.append(f"no-run-journal дольше 2 суток: {out['no_run_journal_old']} событий — ручная проверка (D2)")
    if out["external_in_training"]:
        warn.append(f"события внешних наборов в обучении: {out['external_in_training']} (D7)")
    return out

SQL_SESSIONS = """
    SELECT dataset, count(*) AS sessions, count(DISTINCT actor_key) AS keys,
           count(*) FILTER (WHERE end_reason = 'gap') AS gap, count(*) FILTER (WHERE end_reason = 'cap') AS cap,
           count(*) FILTER (WHERE end_reason = 'open') AS open,
           count(*) FILTER (WHERE run_session_id IS NOT NULL) AS with_run,
           count(*) FILTER (WHERE human_task_id IS NOT NULL) AS with_task,
           count(*) FILTER (WHERE algorithm_version IS DISTINCT FROM :v) AS other_version
      FROM sessions GROUP BY dataset ORDER BY dataset"""
SQL_HAS_ERROR = """
    SELECT dataset, count(*) FILTER (WHERE has_error) AS with_errors,
           count(*) FILTER (WHERE has_error AND only_dryrun) AS only_dryrun
      FROM (SELECT dataset, session_id, bool_or(error_code IS NOT NULL) AS has_error,
                   bool_and(error_code IS NULL OR error_class = 'dryrun') AS only_dryrun
              FROM events WHERE dataset = :own AND session_id IS NOT NULL GROUP BY dataset, session_id) x
     GROUP BY dataset ORDER BY dataset"""
SQL_RUNS = """
    SELECT r.session_id AS run, r.origin, r.started_at, coalesce(r.calls, 0) AS calls,
           count(e.event_id) AS events, count(DISTINCT e.session_id) AS sessions,
           count(DISTINCT e.session_id) FILTER (WHERE s.run_session_id = r.session_id) AS labeled
      FROM generator_runs r
      LEFT JOIN events e ON e.dataset = :own AND e.role_session_name = r.role_session_name
      LEFT JOIN sessions s ON s.session_id = e.session_id
     GROUP BY r.session_id, r.origin, r.started_at, r.calls"""

def sessions_status(conn, horizon: datetime | None, counters: dict, warn: list[str]) -> dict:
    out: dict = {
        "datasets": {r["dataset"]: {k: r[k] for k in ("sessions", "keys", "gap", "cap", "open", "with_run",
                                                       "with_task", "other_version")}
                     for r in q(conn, SQL_SESSIONS, v=ALGORITHM_VERSION)},
        "events_without_session": {ds: c["without_session"] for ds, c in counters.items() if c["without_session"]},
        "has_error": {r["dataset"]: {"sessions": r["with_errors"], "only_dryrun": r["only_dryrun"]}
                      for r in q(conn, SQL_HAS_ERROR, own=OWN)},
        "algorithm_version": ALGORITHM_VERSION,
    }
    runs = q(conn, SQL_RUNS, own=OWN)
    labeled = {r["run_session_id"]: r["n"] for r in q(
        conn, "SELECT run_session_id, count(*) AS n FROM sessions WHERE run_session_id IS NOT NULL GROUP BY 1")}
    known = {r["run"] for r in runs}
    with_events = [r for r in runs if r["events"]]
    missing = [r for r in runs if not r["events"] and r["calls"] and horizon and r["started_at"] < horizon]
    rr = {
        "runs": len(runs),
        "with_events": len(with_events),
        "one_session": sum(1 for r in with_events if r["sessions"] == 1 and r["labeled"] == 1),
        "split": sum(1 for r in with_events if r["sessions"] > 1),
        "not_labeled": sum(1 for r in with_events if r["labeled"] == 0),
        "sessions_with_run": sum(labeled.values()),
        "runs_in_several_sessions": sum(1 for n in labeled.values() if n > 1),
        "unknown_runs": sum(1 for run in labeled if run not in known),
        "without_events": len(runs) - len(with_events),
        "missing_events": len(missing),
        "persona_sessions_without_run": one(
            conn, "SELECT count(DISTINCT e.session_id) FROM events e JOIN sessions s USING (session_id) "
                  "WHERE e.dataset = :own AND e.actor_class = 'persona' AND s.run_session_id IS NULL", own=OWN),
    }
    rr["one_to_one"] = (rr["one_session"] == rr["with_events"] == rr["sessions_with_run"]
                        and not (rr["split"] or rr["runs_in_several_sessions"] or rr["unknown_runs"]))
    out["runs"] = rr
    per_task: dict[str, list[int]] = {}
    for r in q(conn, "SELECT human_task_id AS t, session_id, count(*) AS n FROM events "
                     "WHERE human_task_id IS NOT NULL AND dataset = :own GROUP BY 1, 2", own=OWN):
        per_task.setdefault(r["t"], []).append(r["n"])
    tasks = [r["task_id"] for r in q(conn, "SELECT task_id FROM human_tasks ORDER BY task_id")]
    shares = {t: max(ns) / sum(ns) for t, ns in per_task.items()}
    out["tasks"] = {
        "tasks": len(tasks),
        "with_events": sum(1 for t in tasks if t in per_task),
        "whole_in_one_session": sum(1 for t in tasks if shares.get(t) == 1.0),
        "min_share": round(min(shares.values()), 3) if shares else None,
        "sessions_with_task": one(conn, "SELECT count(*) FROM sessions WHERE human_task_id IS NOT NULL"),
        "conflicts": one(conn, "SELECT count(*) FROM (SELECT session_id FROM events WHERE dataset = :own "
                               "AND human_task_id IS NOT NULL GROUP BY session_id "
                               "HAVING count(DISTINCT human_task_id) > 1) x", own=OWN),
    }
    without = sum(out["events_without_session"].values())
    stale = sum(d["other_version"] for d in out["datasets"].values())
    if without or stale:
        warn.append(f"сессии устарели: событий без сессии {without}, сессий другой версии алгоритма {stale} — "
                    "нужен `import sessions`")
    if rr["split"] or rr["runs_in_several_sessions"] or rr["unknown_runs"] or rr["not_labeled"]:
        warn.append(f"запуски ↔ сессии не 1:1: в нескольких сессиях {rr['split']}, без привязки {rr['not_labeled']}, "
                    f"запуск у нескольких сессий {rr['runs_in_several_sessions']}, неизвестных {rr['unknown_runs']}")
    if missing:
        warn.append(f"запуски без своих событий раньше горизонта данных: {len(missing)} — "
                    + ", ".join(r["run"] for r in missing[:5]))
    return out

SQL_RUN_TOTALS = """
    SELECT r.origin, count(DISTINCT r.session_id) AS runs, max(r.started_at) AS last_run,
           count(c.call_no) AS calls, count(c.event_id) AS linked
      FROM generator_runs r LEFT JOIN generator_calls c ON c.session_id = r.session_id
     GROUP BY r.origin ORDER BY r.origin"""
SQL_UNLINKED = """
    SELECT r.origin, c.session_id, c.call_no, c.t, c.service, c.operation
      FROM generator_calls c JOIN generator_runs r ON r.session_id = c.session_id
     WHERE c.event_id IS NULL ORDER BY c.t, c.session_id, c.call_no"""
SQL_MARKERS = """
    SELECT origin, coalesce(status, '') AS status, coalesce(reason, '') AS reason, count(*) AS n,
           max(coalesce(received_at, scheduled_time)) AS last
      FROM generator_invocations GROUP BY 1, 2, 3 ORDER BY 1, 4 DESC, 2, 3"""

def journals_status(conn, now: datetime, horizon: datetime | None, warn: list[str]) -> dict:
    origins: dict = {}
    for r in q(conn, SQL_RUN_TOTALS):
        origins[r["origin"]] = {"runs": r["runs"], "last_run": iso(r["last_run"]), "calls": r["calls"],
                                "linked": r["linked"], "unlinked": r["calls"] - r["linked"], "markers": {},
                                "last_marker": None}
    unlinked = q(conn, SQL_UNLINKED)
    missing = [r for r in unlinked if horizon and r["t"] < horizon]
    for r in q(conn, SQL_MARKERS):
        o = origins.setdefault(r["origin"], {"runs": 0, "last_run": None, "calls": 0, "linked": 0, "unlinked": 0,
                                             "markers": {}, "last_marker": None})
        key = f"{r['status']}:{r['reason']}" if r["reason"] else r["status"]
        o["markers"][key] = r["n"]
        if r["last"] and (o["last_marker"] is None or iso(r["last"]) > o["last_marker"]):
            o["last_marker"] = iso(r["last"])
    sdk = q(conn, "SELECT origin, count(*) AS n, max(coalesce(received_at, scheduled_time)) AS last "
                  "FROM generator_invocations WHERE reason = 'sdk' AND coalesce(received_at, scheduled_time) >= :since "
                  "GROUP BY 1 ORDER BY 1", since=now - SDK_WINDOW)
    bot = q(conn, "SELECT count(*) AS n, max(at) AS last FROM human_task_events")[0]
    out = {
        "origins": origins,
        "horizon": iso(horizon),
        "unlinked_missing": len(missing),
        "unlinked_examples": [{"origin": r["origin"], "session_id": r["session_id"], "call_no": r["call_no"],
                               "t": iso(r["t"]), "call": f"{r['service']}:{r['operation']}"} for r in missing[:5]],
        "sdk_last_week": {r["origin"]: {"markers": r["n"], "last": iso(r["last"])} for r in sdk},
        "bot": {
            "task_events": bot["n"], "last_task_event": iso(bot["last"]),
            "tasks": {f"{'plan' if r['planned'] else 'test'}:{r['outcome']}": r["n"] for r in q(
                conn, "SELECT planned, coalesce(outcome, '') AS outcome, count(*) AS n FROM human_tasks "
                      "GROUP BY 1, 2 ORDER BY 1 DESC, 2")},
            "plans": [r["week"] for r in q(conn, "SELECT week FROM human_plans ORDER BY week")],
        },
    }
    if missing:
        warn.append(f"вызовы без события раньше горизонта данных: {len(missing)} — первый "
                    f"{out['unlinked_examples'][0]['session_id']} №{out['unlinked_examples'][0]['call_no']}")
    if sdk:
        warn.append("маркеры skipped:sdk за 7 дней: " + ", ".join(f"{r['origin']} {r['n']}" for r in sdk))
    return out

def archive_status(data_dir: Path, now: datetime, warn: list[str]) -> dict:
    path = data_dir / "sync" / "archive-index.json"
    try:
        index = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        warn.append("архив: указателя data/sync/archive-index.json нет")
        return {"index": False}
    except (OSError, ValueError) as exc:
        warn.append(f"архив: указатель не читается ({type(exc).__name__})")
        return {"index": False}
    objects = index.get("objects") or {}
    conflicts = index.get("conflicts") or {}
    eh_items, rejected = archive.eh_items(data_dir)
    laptop_items, laptop = archive.laptop_items(data_dir, now)
    out = {
        "index": True,
        "objects": len(objects),
        "bytes": sum(o.get("size") or 0 for o in objects.values()),
        "last_run": index.get("last_run"),
        "latest": archive.latest({"objects": objects}),
        "conflicts": len(conflicts),
        "pending": {"event_history": sum(1 for i in eh_items if i.key not in objects),
                    "laptop_days": sum(1 for i in laptop_items if i.key not in objects)},
        "fingerprint_changed": sum(1 for i in eh_items + laptop_items
                                   if i.key in objects and objects[i.key].get("fingerprint") != i.fingerprint),
        "open_laptop_days": laptop["open_days"],
        "rejected": rejected + laptop["undated"],
    }
    if out["conflicts"]:
        warn.append(f"архив: конфликтов {out['conflicts']} — разобрать вручную (перезаписать архив нельзя)")
    p = out["pending"]
    if p["event_history"] or p["laptop_days"]:
        warn.append(f"архив: не заархивировано — объектов Event History {p['event_history']}, "
                    f"закрытых дней ноутбука {p['laptop_days']}")
    return out

def attempt_summary(a: dict | None) -> dict | None:
    if not a:
        return None
    parts = {name: (p.get("status") if p.get("status") != "error" else f"error:{p.get('error')}")
             for name, p in (a.get("parts") or {}).items() if isinstance(p, dict)}
    started, finished = opt_time(a.get("started_at")), opt_time(a.get("finished_at"))
    return {"status": a.get("status"), "reason": a.get("reason"), "error": a.get("error"),
            "trigger": a.get("trigger"), "started_at": a.get("started_at"), "finished_at": a.get("finished_at"),
            "parts": parts,
            "clock_jump": bool(started and finished and finished < started)}

def parse_systemctl_show(stdout: str) -> dict:
    units: dict = {}
    for block in stdout.strip().split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        for key, value in list(props.items()):
            if value.startswith("@") and value[1:].isdigit():
                props[key] = iso(datetime.fromtimestamp(int(value[1:]), timezone.utc))
            elif value == "":
                props[key] = None
        if props.get("Id"):
            units[props.pop("Id")] = props
    return units

def systemd_timer() -> dict:
    cmd = ["systemctl", "--user", "show", TIMER_UNIT, SERVICE_UNIT, "--property=" + ",".join(TIMER_PROPS),
           "--timestamp=unix"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "error": type(exc).__name__}
    if res.returncode != 0:
        return {"available": False, "error": f"exit {res.returncode}"}
    units = parse_systemctl_show(res.stdout)
    return {"available": True, "timer": units.get(TIMER_UNIT) or {}, "service": units.get(SERVICE_UNIT) or {}}

def sync_status(data_dir: Path, now: datetime, timer_probe, warn: list[str]) -> dict:
    path = data_dir / "sync" / "status.json"
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        status = {}
        warn.append("сбор: data/sync/status.json нет — sync не запускался")
    except (OSError, ValueError) as exc:
        status = {}
        warn.append(f"сбор: status.json не читается ({type(exc).__name__})")
    last, last_ok = attempt_summary(status.get("last")), attempt_summary(status.get("last_ok"))
    last_fast_ok = attempt_summary(status.get("last_fast_ok"))
    ok_at = opt_time((last_ok or {}).get("finished_at"))
    fast_ok_at = opt_time((last_fast_ok or {}).get("finished_at"))
    timer = timer_probe()
    out = {
        "last": last,
        "last_ok": last_ok,
        "last_ok_age_hours": hours(now - ok_at) if ok_at else None,
        "last_fast_ok": last_fast_ok,
        "last_fast_ok_age_minutes": round((now - fast_ok_at).total_seconds() / 60, 1) if fast_ok_at else None,
        "timer": timer,
    }
    if last and last["status"] == "error":
        bad = [f"{k}={v}" for k, v in last["parts"].items() if str(v).startswith("error")] or [str(last["error"])]
        warn.append(f"сбор: последняя попытка ({last['started_at']}) — ошибка: {', '.join(bad)}")
    if timer.get("available"):
        t, s = timer["timer"], timer["service"]
        if t.get("ActiveState") != "active" or t.get("UnitFileState") != "enabled":
            warn.append(f"таймер сбора: ActiveState={t.get('ActiveState')}, UnitFileState={t.get('UnitFileState')}")
        if s.get("Result") not in (None, "success"):
            warn.append(f"служба сбора: последний результат {s.get('Result')} (код {s.get('ExecMainStatus')})")
    return out

SQL_FLAWS_FILES = """
    SELECT count(*) AS files, count(*) FILTER (WHERE status <> 'ok') AS errors,
           coalesce(sum(records) FILTER (WHERE status = 'ok'), 0) AS records
      FROM ingest_files WHERE source = :src"""

def flaws_status(conn, data_dir: Path, counters: dict, warn: list[str]) -> dict | None:
    from .ingest import flaws as ifl

    dirs = ifl.dataset_dirs(data_dir)
    c = counters.get(ifl.DATASET)
    if not dirs and not c:
        return None
    downloads, expected = [], None
    for d in dirs:
        rel = d.relative_to(data_dir).as_posix()
        try:
            m = ifl.load_manifest(d)
        except ValueError:
            downloads.append({"dir": rel, "manifest": False})
            warn.append(f"flaws.cloud {rel}: manifest.json не читается")
            continue
        tar = d / m["file"]
        size = tar.stat().st_size if tar.is_file() else None
        exp = (m.get("expected") or {}).get("events")
        if isinstance(exp, int):
            expected = exp
        downloads.append({"dir": rel, "manifest": True, "archive_size_ok": size == m["size"],
                          "extracted": (d / ifl.EXTRACTED).is_dir(), "expected_records": exp})
        if size != m["size"]:
            warn.append(f"flaws.cloud {rel}: архива нет или его размер не совпадает с manifest.json")
    f = q(conn, SQL_FLAWS_FILES, src=ifl.SOURCE)[0]
    c = c or {}
    events = c.get("events", 0)
    out = {
        "downloads": downloads,
        "files": f["files"], "file_errors": f["errors"], "records": f["records"], "expected_records": expected,
        "events": events, "repeats": f["records"] - events,
        "first": iso(c.get("first")), "last": iso(c.get("last")),
        "source_rows": c.get("source_rows", 0), "events_with_source": c.get("source_events", 0),
        "multi_source": c.get("multi_source", 0), "divergent": c.get("divergent", 0),
        "training": c.get("training", 0), "not_external": c.get("not_external", 0),
    }
    if expected is not None and f["files"] and not f["errors"] and f["records"] != expected:
        warn.append(f"flaws.cloud: записей в кусках {f['records']}, на странице набора {expected}")
    if out["not_external"]:
        warn.append(f"flaws.cloud: событий не класса external — {out['not_external']} (D7)")
    if events != out["events_with_source"]:
        warn.append(f"flaws.cloud: событий без источника — {events - out['events_with_source']}")
    if out["divergent"]:
        warn.append(f"flaws.cloud: расхождения содержимого между кусками — {out['divergent']} событий")
    return out

def synthetic_problem(p: dict) -> str:
    b = p.get("batch")
    texts = {
        "missing-on-disk": f"партия {b} в БД, а на диске её нет — вернуть файлы или `import synthetic --remove {b}`",
        "changed": f"файл событий партии {b} изменился после импорта — `import synthetic --remove {b}`, "
                   "затем `import synthetic`",
        "manifest": f"manifest.json партии {b} не читается или неполон",
        "events": f"события партии {b} ≠ манифесту: в БД {p.get('db')}, в манифесте {p.get('manifest')}, "
                  f"общих {p.get('common')}",
        "sessions": f"сессии D1 партии {b} ≠ манифесту: в БД {p.get('db')}, в манифесте {p.get('manifest')}, "
                    f"общих {p.get('common')}, с событиями других партий {p.get('foreign')}",
        "training": f"события партии {b} в обучении: {p.get('events')} (D7)",
        "not-external": f"события партии {b} не класса external: {p.get('events')}",
        "mixed-sessions": f"сессий из событий нескольких партий: {p.get('count')} — окна партий пересекаются",
        "multi-batch": f"событий в нескольких партиях: {p.get('count')}",
        "without-batch": f"событий без партии: {p.get('count')}",
    }
    return "синтетика: " + texts.get(p["problem"], f"{p['problem']} {b or ''}".strip())

def synthetic_status(conn, data_dir: Path, warn: list[str]) -> dict | None:
    from .ingest import synthetic as isy

    out = isy.check_batches(conn, data_dir)
    if not (out["batches"] or out["not_imported"] or out["skipped"] or out["events"]):
        return None
    warn.extend(synthetic_problem(p) for p in out["problems"])
    return out

def collect(engine, data_dir: Path, now: datetime | None = None, timer_probe=systemd_timer,
            engine_error: str | None = None) -> dict:
    now = now or eh.utc_now()
    warn: list[str] = []
    report: dict = {"version": STATUS_VERSION, "generated_at": iso(now), "t0": iso(T0)}
    report["event_history"] = event_history_status(data_dir, now, warn)
    if engine is None:
        report["db"] = {"available": False, "error": engine_error or "нет движка БД"}
        warn.append(f"БД недоступна: {report['db']['error']}")
    else:
        try:
            with engine.connect() as conn:
                conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
                conn.execute(text("SET LOCAL TIME ZONE 'UTC'"))
                report["db"] = {"available": True}
                report["events"], counters = events_status(conn, warn)
                report["imports"] = imports_status(conn, data_dir, warn)
                windows = eh_db_windows(conn)
                for region in eh.REGIONS:
                    w = windows.get(region) or []
                    report["event_history"][region]["in_db"] = {
                        "runs": len(w), "covered_until": iso(max((end for _, end in w), default=None))}
                trail = report["trail"] = trail_status(conn, warn)
                report["reconcile"] = reconcile_status(conn, trail, windows.get("us-east-2") or [], warn)
                ends = [opt_time(trail["last_event"])] + [max((end for _, end in windows.get(r) or []), default=None)
                                                          for r in eh.REGIONS]
                horizon = min(ends) - HORIZON_MARGIN if all(ends) else None
                report["labels"] = labels_status(conn, now, counters, warn)
                report["sessions"] = sessions_status(conn, horizon, counters, warn)
                report["journals"] = journals_status(conn, now, horizon, warn)
                fl = flaws_status(conn, data_dir, counters, warn)
                if fl is not None:
                    report["flaws"] = fl
                sy = synthetic_status(conn, data_dir, warn)
                if sy is not None:
                    report["synthetic"] = sy
                conn.rollback()
        except OperationalError as exc:
            report["db"] = {"available": False, "error": type(exc.orig or exc).__name__}
            warn.append(f"БД недоступна: {report['db']['error']}")
    report["archive"] = archive_status(data_dir, now, warn)
    report["sync"] = sync_status(data_dir, now, timer_probe, warn)
    report["warnings"] = warn
    return report

def n(value) -> str:
    return "—" if value is None else f"{value:,}".replace(",", " ")

def dec(value) -> str:
    return "—" if value is None else f"{value:.1f}".replace(".", ",")

def t(value: str | None) -> str:
    return "—" if not value else value.replace("T", " ").removesuffix("Z")[:16]

def pairs(d: dict, limit: int | None = None) -> str:
    items = list(d.items())
    shown = " · ".join(f"{k or '—'} {n(v)}" for k, v in items[:limit])
    return shown + (f" · …ещё {len(items) - limit}" if limit and len(items) > limit else "")

def render_text(r: dict) -> str:
    out = [f"TrailSentinel — статус на {t(r['generated_at'])} UTC (T0 {r['t0'].replace('T', ' ').rstrip('Z')})"]

    def section(title: str) -> None:
        out.append("")
        out.append(title)

    def line(s: str) -> None:
        out.append("  " + s)

    if r.get("events"):
        e = r["events"]
        section("События")
        for ds, d in e["datasets"].items():
            regions = e["regions"].get(ds)
            line(f"{ds}: {n(d['events'])} (data events {n(d['data_events'])}), {t(d['first'])} … {t(d['last'])}"
                 + (f"; регионы: {pairs(regions)}" if regions else ""))
        line("источники: " + " · ".join(f"{s} {n(v['events'])}" + (f" ({n(v['rows'])} строк)" if v["rows"] != v["events"]
                                                                  else "") for s, v in e["sources"].items()))
        line("сочетания: " + pairs(e["combinations"]))
        line(f"расхождения содержимого {n(e['divergent'])} · без источника {n(e['without_source'])} · "
             f"файлов в реестре {n(sum(f['files'] for f in e['files'].values()))}, нечитаемых "
             f"{n(sum(f['errors'] for f in e['files'].values()))}")
    if r.get("imports"):
        i = r["imports"]
        section("Импорт (сырые файлы ↔ реестр, по пути и размеру)")
        files = sum(s["files"] for s in i["sources"].values())
        line(f"файлов {n(files)}; не импортировано {n(i['pending'])}; есть в реестре, нет на диске "
             f"{n(i['missing_on_disk'])}")
        for s, c in i["sources"].items():
            if c["new"] or c["changed"]:
                line(f"{s}: новых {n(c['new'])}, изменившихся {n(c['changed'])}")
    section("Event History (manifest.json)")
    for region, x in r["event_history"].items():
        gaps = ", ".join(f"{t(a)} … {t(b)}" for a, b in x["gaps_since_t0"]) or "нет"
        db = x.get("in_db")
        line(f"{region}: покрыто до {t(x['covered_until'])} ({dec(x['age_hours'])} ч назад), разрывов с T0 — {gaps}; "
             f"до потери {dec(x['days_left'])} дн.; выгрузок {n(x['runs'])}"
             + (f" (в БД {n(db['runs'])})" if db else "")
             + (f"; окон в будущее {len(x['future_windows'])}" if x["future_windows"] else "")
             + (f"; незавершённых {x['partial']}" if x["partial"] else ""))
    if r.get("trail"):
        tr = r["trail"]
        h, d = tr["hours"], tr["delivery_minutes"]
        section("trail")
        line(f"файлов {n(tr['files'])}, события {t(tr['first_event'])} … {t(tr['last_event'])}; "
             f"последний файл доставлен {t(tr['last_delivered'])}")
        line(f"часов после T0 {n(h['checked'])}, без событий {n(h['empty'])} (минимум {n(h['min'])}, "
             f"медиана {dec(h['median'])} в час)")
        line(f"задержка доставки: медиана {dec(d['p50'])} мин, p95 {dec(d['p95'])}, максимум {dec(d['max'])}"
             + (f"; без LastModified {n(tr['without_last_modified'])}" if tr["without_last_modified"] else ""))
    if r.get("reconcile"):
        c = r["reconcile"]
        o = c["overlap"]
        section("Сверка Event History us-east-2 ↔ trail (management events)")
        line(f"пересечение {t(c['trail_from'])} … {t(min(filter(None, [c['trail_until'], c['eh_until']]), default=None))}: "
             f"в обоих {n(o['both'])}, только trail {n(o['trail_only'])}, только Event History {n(o['eh_only'])}; "
             f"дней {len(c['days'])}")
        bad = [x for x in c["days"] if x["trail_only"] or x["eh_only"]]
        for x in bad[:10]:
            line(f"  {x['day']}: в обоих {n(x['both'])}, только trail {n(x['trail_only'])}, "
                 f"только Event History {n(x['eh_only'])}")
        names = {"before_trail": "до начала trail", "tail": "хвост", "eh_gap": "вне окон Event History"}
        kinds = {"both": "в обоих", "trail_only": "только trail", "eh_only": "только Event History"}
        rest = []
        for key, title in names.items():
            v = c["outside"][key]
            if any(v.values()):
                rest.append(f"{title} — " + ", ".join(f"{kinds[k]} {n(x)}" for k, x in v.items() if x))
        line("вне пересечения (не расхождения): " + ("; ".join(rest) or "нет"))
    if r.get("labels"):
        lb = r["labels"]
        section("Метки")
        for ds, ph in lb["phases"].items():
            line(f"{ds}: фазы — {pairs(ph)}")
            line("  классы — " + " · ".join(f"{k or '—'} {n(v['events'])}" + (f" (обучение {n(v['training'])})"
                                                                         if v["training"] else "")
                                            for k, v in lb["classes"].get(ds, {}).items()))
            tr = lb["training"].get(ds, {})
            line(f"  обучение {n(tr.get('training', 0))}; исключены — "
                 + pairs({k: v for k, v in tr.items() if k != "training"}))
            if lb["errors"].get(ds):
                line("  ошибки — " + " · ".join(f"{k} {n(v['events'])}" + (f" (обучение {n(v['training'])})"
                                                                          if v["training"] else "")
                                               for k, v in lb["errors"][ds].items()))
        line(f"unknown {n(lb['unknown'])} · no-run-journal {n(lb['no_run_journal'])} (дольше 2 суток "
             f"{n(lb['no_run_journal_old'])}; пилот {n(lb.get('no_run_journal_pilot', 0))}"
             + (f"; проверено {n(lb['no_run_journal_reviewed'])}" if lb.get("no_run_journal_reviewed") else "")
             + f") · без меток {n(lb['unlabeled'])} · версия правил {lb['rules_version']} "
               f"(meta {lb['meta']['labels_version']})")
        for x in lb.get("pilot_sessions", []):
            line(f"  пилот: {x['session']} — событий {n(x['events'])}, с {t(x['first'])}")
        for x in lb.get("reviewed_no_journal_sessions", []):
            extra = f" ({x['reason']})" if x.get("reason") else ""
            line(f"  проверено вручную: {x['session']} — событий {n(x['events'])}, с {t(x['first'])}{extra}")
        for x in lb["unknown_list"]:
            line(f"  unknown: {t(x['time'])} {x['source']} {x['name']} {x['arn'] or x['invoked_by'] or x['identity_type']}")
        for x in lb["no_run_journal_list"]:
            line(f"  no-run-journal: {t(x['time'])} {x['name']} {x['role_session_name']}")
    if r.get("sessions"):
        s = r["sessions"]
        section("Сессии (D1)")
        for ds, d in s["datasets"].items():
            he = s["has_error"].get(ds)
            line(f"{ds}: сессий {n(d['sessions'])}, ключей {n(d['keys'])}; gap {n(d['gap'])}, cap {n(d['cap'])}, "
                 f"open {n(d['open'])}"
                 + (f"; с ошибками {n(he['sessions'])} (только dryrun {n(he['only_dryrun'])})" if he else ""))
        rr, tk = s["runs"], s["tasks"]
        line(f"запуски ↔ сессии: {n(rr['one_session'])}/{n(rr['with_events'])}, "
             + ("1:1" if rr["one_to_one"] else "НЕ 1:1")
             + f"; запусков {n(rr['runs'])}, без своих событий {n(rr['without_events'])} "
               f"(раньше горизонта {n(rr['missing_events'])})")
        line(f"задания: {n(tk['whole_in_one_session'])}/{n(tk['with_events'])} целиком в одной сессии"
             f" (минимальная доля {dec(None if tk['min_share'] is None else tk['min_share'] * 100)} %); "
             f"заданий {n(tk['tasks'])}, конфликтов {n(tk['conflicts'])}")
        line(f"событий без сессии {n(sum(s['events_without_session'].values()))} · версия алгоритма "
             f"{s['algorithm_version']}")
    if r.get("journals"):
        j = r["journals"]
        section("Журналы")
        for origin, o in j["origins"].items():
            line(f"{origin}: запусков {n(o['runs'])} (последний {t(o['last_run'])}), вызовов {n(o['calls'])}, "
                 f"без события {n(o['unlinked'])}; маркеры — {pairs(o['markers'])} (последний {t(o['last_marker'])})")
        b = j["bot"]
        line(f"бот: событий {n(b['task_events'])} (последнее {t(b['last_task_event'])}), задания — "
             f"{pairs(b['tasks'])}; планы — {', '.join(b['plans']) or 'нет'}")
        line(f"горизонт данных {t(j['horizon'])}: вызовов без события раньше него {n(j['unlinked_missing'])}")
    fl = r.get("flaws")
    if fl:
        section("flaws.cloud (внешний набор, D7)")
        line(f"записей в кусках {n(fl['records'])}"
             + (f" (на странице набора {n(fl['expected_records'])})" if fl["expected_records"] is not None else "")
             + f"; событий {n(fl['events'])}, слитых повторов {n(fl['repeats'])}; файлов {n(fl['files'])}, "
               f"нечитаемых {n(fl['file_errors'])}")
        line(f"события {t(fl['first'])} … {t(fl['last'])}; строк источников {n(fl['source_rows'])}, событий из "
             f"нескольких кусков {n(fl['multi_source'])}, расхождений содержимого {n(fl['divergent'])}; в обучении "
             f"{n(fl['training'])}, не external {n(fl['not_external'])}")
        for d in fl["downloads"]:
            line(f"{d['dir']}: " + ("manifest.json не читается" if not d["manifest"] else
                                    ("архив = manifest.json по размеру" if d["archive_size_ok"]
                                     else "архива нет или размер не тот") + ", "
                                    + ("распакован" if d["extracted"] else "не распакован")))
    sy = r.get("synthetic")
    if sy:
        section("Синтетика (набор synthetic, D5; в обучение не идёт)")
        line(f"партий в БД {n(len(sy['batches']))}; событий {n(sy['events'])}, сессий {n(sy['sessions'])}; без партии "
             f"{n(sy['without_batch'])}, в нескольких партиях {n(sy['multi_batch'])}, сессий из нескольких партий "
             f"{n(sy['mixed_sessions'])}")
        for name, b in sy["batches"].items():
            head = f"{name}: события {t(b['first'])} … {t(b['last'])}"
            if "events_match" not in b:
                line(f"{head}; в БД событий {n(b['events'])}, сессий {n(b['sessions'])}; "
                     + ("на диске нет" if not b["on_disk"] else "манифест не читается"))
                continue
            line(f"{head}; seed {b['seed']}, сценариев {n(b['scenarios'])}"
                 + (", dev" if b.get("dev") else "")
                 + f"; события {n(b['events'])} " + ("= манифесту" if b["events_match"]
                                                     else f"≠ манифесту ({n(b['manifest_events'])})")
                 + f" (вредоносных {n(b['malicious'])} из {n(b['manifest_malicious'])}); сессии {n(b['sessions'])} "
                 + ("= манифесту" if b["sessions_match"] else f"≠ манифесту ({n(b['manifest_sessions'])})")
                 + f"; в обучении {n(b['training'])}, не external {n(b['not_external'])}"
                 + ("; ФАЙЛ ИЗМЕНИЛСЯ" if b.get("changed") else ""))
        line("на диске, не импортированы: " + (", ".join(sy["not_imported"]) or "нет")
             + (" (справка: `import synthetic`)" if sy["not_imported"] else ""))
        if sy["skipped"]:
            line("пропущены каталоги: " + ", ".join(f"{x['path']} ({x['reason']})" for x in sy["skipped"]))
    a = r.get("archive") or {}
    section("Архив (archive/ ops-бакета)")
    if a.get("index"):
        latest = a["latest"]
        line(f"объектов {n(a['objects'])} ({dec(a['bytes'] / 1e6)} МБ), последний прогон {t(a['last_run'])}; "
             f"последние выгрузки: " + ", ".join(f"{k} {v}" for k, v in latest.items() if k != "laptop")
             + f"; день ноутбука {latest.get('laptop', '—')}")
        line(f"не заархивировано: Event History {n(a['pending']['event_history'])}, закрытых дней ноутбука "
             f"{n(a['pending']['laptop_days'])}; открытых дней {n(a['open_laptop_days'])}; конфликтов "
             f"{n(a['conflicts'])}" + (f"; отпечаток изменился {n(a['fingerprint_changed'])}"
                                       if a["fingerprint_changed"] else ""))
    else:
        line("указателя нет")
    sy = r["sync"]
    section("Сбор (sync)")
    for title, x in (("последняя попытка", sy["last"]), ("последний успешный", sy["last_ok"])):
        if not x:
            line(f"{title}: нет")
            continue
        extra = f", причина {x['reason']}" if x.get("reason") else ""
        line(f"{title}: {x['status']}{extra} ({x['trigger']}) {t(x['started_at'])} … {t(x['finished_at'])}"
             + (" — часы переведены во время попытки" if x["clock_jump"] else ""))
    line(f"с последнего успешного сбора прошло {dec(sy['last_ok_age_hours'])} ч")
    if sy.get("last_fast_ok"):
        fo = sy["last_fast_ok"]
        line(f"последний быстрый сбор: {fo['status']} ({fo['trigger']}) {t(fo['started_at'])} … {t(fo['finished_at'])} "
             f"({dec(sy.get('last_fast_ok_age_minutes'))} мин назад)")
    tm = sy["timer"]
    if tm.get("available"):
        ti, sv = tm["timer"], tm["service"]
        line(f"таймер: {ti.get('ActiveState')}, {ti.get('UnitFileState')}; последний запуск "
             f"{t(ti.get('LastTriggerUSec'))}, следующий {t(ti.get('NextElapseUSecRealtime'))}; служба — "
             f"{sv.get('Result')}")
    else:
        line(f"таймер: нет данных ({tm.get('error')})")
    section("Предупреждения" + (f" ({len(r['warnings'])})" if r["warnings"] else ": нет"))
    for w in r["warnings"]:
        line("- " + w)
    return "\n".join(out)

def main(args: argparse.Namespace) -> int:
    from .store import db

    engine, error = None, None
    try:
        engine = db.make_engine()
    except RuntimeError as exc:
        error = str(exc)
    try:
        report = collect(engine, Path(args.data_dir), engine_error=error)
    finally:
        if engine is not None:
            engine.dispose()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_text(report))
    return 0 if report["db"]["available"] else 1
