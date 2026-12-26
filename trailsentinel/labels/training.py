from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Mapping, Sequence

from .. import cloudtrail as ct
from . import actors, errors

__all__ = [
    "DATASET_OWN",
    "EXTERNAL_CLASS",
    "REASON_DATASET",
    "REASON_SETUP",
    "REASON_MANUAL",
    "REASON_NO_JOURNAL",
    "SCHEDULED",
    "Run",
    "Task",
    "EventLabels",
    "class_reason",
    "run_names",
    "find_run",
    "find_task",
    "label_external",
    "label_event",
]

DATASET_OWN = "own"
EXTERNAL_CLASS = "external"
REASON_DATASET = "dataset"
REASON_SETUP = "phase-setup"
REASON_MANUAL = "manual-run"
REASON_NO_JOURNAL = "no-run-journal"
SCHEDULED = "schedule"

@dataclass(frozen=True)
class Run:
    session_id: str
    trigger: str

@dataclass(frozen=True)
class Task:
    task_id: str
    window: actors.HumanWindow

@dataclass(frozen=True)
class EventLabels:
    phase: str | None
    actor_class: str
    error_class: str | None
    run_session_id: str | None
    human_task_id: str | None
    is_training: bool
    exclude_reason: str | None

def class_reason(cls: str) -> str:
    return f"class:{cls}"

def run_names(e: dict) -> list[str]:
    names = [ct.session_name(e)]
    if e.get("eventName") == "AssumeRole":
        rp = e.get("requestParameters")
        target = rp.get("roleSessionName") if isinstance(rp, dict) else None
        if isinstance(target, str):
            names.append(target)
    return [n for n in names if n]

def find_run(e: dict, runs: Mapping[str, Run]) -> Run | None:
    for name in run_names(e):
        run = runs.get(name)
        if run is not None:
            return run
    return None

def find_task(t: datetime, tasks: Sequence[Task]) -> Task | None:
    for task in sorted(tasks, key=lambda x: (x.window.start, x.task_id)):
        if t in task.window:
            return task
    return None

def label_external(error_code: str | None) -> EventLabels:
    return EventLabels(None, EXTERNAL_CLASS, errors.error_class(error_code), None, None, False, REASON_DATASET)

def label_event(e: dict, t0: str | datetime | None, tasks: Sequence[Task] = (),
                runs: Mapping[str, Run] | None = None, dataset: str = DATASET_OWN) -> EventLabels:
    if dataset != DATASET_OWN:
        return label_external(e.get("errorCode"))
    err = errors.error_class(e.get("errorCode"))
    runs = runs or {}
    phase, cls = actors.classify(e, t0, [task.window for task in tasks])
    run = find_run(e, runs)
    task = find_task(actors.parse_time(e["eventTime"]), tasks) if cls == "human" else None
    if phase != "collection":
        reason = REASON_SETUP
    elif cls not in actors.TRAINING_CLASSES:
        reason = class_reason(cls)
    elif run is not None and run.trigger != SCHEDULED:
        reason = REASON_MANUAL
    elif cls == "persona" and run is None:
        reason = REASON_NO_JOURNAL
    else:
        reason = None
    return EventLabels(phase, cls, err, run.session_id if run else None, task.task_id if task else None,
                       reason is None, reason)
