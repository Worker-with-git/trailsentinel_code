from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

__all__ = ["COLLECTED_REGIONS", "TRAIL_REGION", "SELECTORS_FILE", "VISIBLE", "DataSelector", "load_selectors",
           "data_resource_arns", "visibility"]

COLLECTED_REGIONS = ("us-east-2", "us-east-1")
TRAIL_REGION = "us-east-2"
SELECTORS_FILE = Path("infra/aws/s2/event-selectors.json")
VISIBLE = "visible"

@dataclass(frozen=True)
class DataSelector:
    resource_type: str
    prefixes: tuple[str, ...]

def load_selectors(path: Path = SELECTORS_FILE) -> tuple[DataSelector, ...]:
    out = []
    for sel in json.loads(Path(path).read_text(encoding="utf-8")):
        fields = {f["Field"]: f for f in sel.get("FieldSelectors", [])}
        if fields.get("eventCategory", {}).get("Equals") != ["Data"]:
            continue
        types = fields.get("resources.type", {}).get("Equals") or []
        prefixes = tuple(fields.get("resources.ARN", {}).get("StartsWith") or ())
        out.extend(DataSelector(t, prefixes) for t in types)
    return tuple(out)

def data_resource_arns(e: dict) -> Iterable[tuple[str, str]]:
    for r in e.get("resources") or ():
        arn = r.get("ARN") or r.get("ARNPrefix")
        if r.get("type") and arn:
            yield r["type"], arn

def visibility(e: dict, selectors: Iterable[DataSelector], log_denied_data: bool = True) -> str:
    region = e.get("awsRegion")
    if region not in COLLECTED_REGIONS:
        return "region"
    if e.get("eventCategory") != "Data":
        return VISIBLE
    if region != TRAIL_REGION:
        return "data-region"
    sels = tuple(selectors)
    if not any(s.resource_type == t and any(arn.startswith(p) for p in s.prefixes)
               for t, arn in data_resource_arns(e) for s in sels):
        return "data-selector"
    if e.get("errorCode") == "AccessDenied" and not log_denied_data:
        return "data-denied"
    return VISIBLE
