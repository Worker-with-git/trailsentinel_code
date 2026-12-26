from __future__ import annotations

from dataclasses import dataclass

from . import actors

EVENTS = ("card_sent", "started", "done", "skipped", "missed")
END_EVENTS = ("done", "skipped")
OUTCOMES = ("done", "skipped", "open", "missed", "skipped_before_start", "no_answer")

@dataclass(frozen=True)
class TaskWindow:
    task_id: str
    card_id: str
    rare: bool
    outcome: str
    started: str | None
    ended: str | None
    window: actors.HumanWindow | None

def task_windows(records: list[dict]) -> list[TaskWindow]:
    by_task: dict[str, list[dict]] = {}
    for record in records:
        by_task.setdefault(record["task_id"], []).append(record)
    result = []
    for task_id in sorted(by_task):
        events = sorted(by_task[task_id],
                        key=lambda r: (actors.parse_time(r["at"]), EVENTS.index(r["event"])))
        first = events[0]
        card_id, rare = str(first.get("card_id")), bool(first.get("rare"))
        starts = [r for r in events if r["event"] == "started"]
        if not starts:
            kinds = {r["event"] for r in events}
            outcome = ("missed" if "missed" in kinds else
                       "skipped_before_start" if "skipped" in kinds else "no_answer")
            result.append(TaskWindow(task_id, card_id, rare, outcome, None, None, None))
            continue
        started = starts[0]["at"]
        ends = [r for r in events
                if r["event"] in END_EVENTS and actors.parse_time(r["at"]) >= actors.parse_time(started)]
        ended = ends[0]["at"] if ends else None
        result.append(TaskWindow(task_id, card_id, rare, ends[0]["event"] if ends else "open",
                                 started, ended, actors.human_window(started, ended)))
    return result
