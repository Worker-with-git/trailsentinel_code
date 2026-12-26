from __future__ import annotations

import bisect
import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable, Sequence

import numpy as np

from .. import cloudtrail as ct
from ..labels import actors, errors
from . import filters

__all__ = [
    "ERROR",
    "READ_ONLY",
    "VIA",
    "REGION",
    "ADDRESS",
    "CLIENT",
    "CATEGORICAL",
    "NUMERIC",
    "DT_CAP_S",
    "PAD_CODE",
    "IpRanges",
    "load_ip_ranges",
    "latest_ip_ranges",
    "token",
    "error_value",
    "read_only_value",
    "via_value",
    "region_value",
    "address_value",
    "client_value",
    "time_values",
    "Encoded",
    "encode",
    "session_features",
]

ERROR = ("none",) + errors.ERROR_CLASSES
READ_ONLY = ("true", "false", "unknown")
VIA = ("none", "lambda", "other")
REGION = ("us-east-2", "us-east-1", "other")
ADDRESS = ("service", "aws", "external", "internal", "other")
CLIENT = ("boto3", "aws-cli", "console", "service", "other")
CATEGORICAL = (("error", ERROR), ("read_only", READ_ONLY), ("via", VIA), ("region", REGION),
               ("address", ADDRESS), ("client", CLIENT))
NUMERIC = ("log_dt", "hour_sin", "hour_cos", "weekend")
DT_CAP_S = 1800.0
PAD_CODE = 0

_CODES = tuple({v: i + 1 for i, v in enumerate(values)} for _, values in CATEGORICAL)
_LOG_DT_CAP = math.log1p(DT_CAP_S)
_LAMBDA = "lambda.amazonaws.com"
_SERVICE_SUFFIX = ".amazonaws.com"
_INTERNAL = "AWS Internal"
_SDK_PYTHON = frozenset({"boto3", "botocore"})
_SERVICE_AGENTS = frozenset({"awslambda-worker", "aws-internal"})

def _merge(nets: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> tuple[list[int], list[int]]:
    starts: list[int] = []
    ends: list[int] = []
    for a, b in sorted((int(n.network_address), int(n.broadcast_address)) for n in nets):
        if starts and a <= ends[-1] + 1:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)
    return starts, ends

@dataclass
class IpRanges:
    v4: tuple[list[int], list[int]]
    v6: tuple[list[int], list[int]]
    info: dict
    _cache: dict = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_json(cls, data: dict, info: dict | None = None) -> "IpRanges":
        v4 = [ipaddress.IPv4Network(p["ip_prefix"]) for p in data.get("prefixes") or []]
        v6 = [ipaddress.IPv6Network(p["ipv6_prefix"]) for p in data.get("ipv6_prefixes") or []]
        meta = {"createDate": data.get("createDate"), "syncToken": data.get("syncToken"),
                "ipv4_prefixes": len(v4), "ipv6_prefixes": len(v6), **(info or {})}
        return cls(_merge(v4), _merge(v6), meta)

    def contains(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        key = int(ip)
        starts, ends = self.v4 if ip.version == 4 else self.v6
        i = bisect.bisect_right(starts, key) - 1
        return i >= 0 and key <= ends[i]

    def kind(self, value: str) -> str | None:
        if value not in self._cache:
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                self._cache[value] = None
            else:
                self._cache[value] = "aws" if self.contains(ip) else "external"
        return self._cache[value]

def load_ip_ranges(path: Path) -> IpRanges:
    raw = Path(path).read_bytes()
    return IpRanges.from_json(json.loads(raw), {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)})

def latest_ip_ranges(data_dir: Path) -> Path:
    found = sorted((Path(data_dir) / "raw" / "ip-ranges").glob("*/ip-ranges.json"))
    if not found:
        raise FileNotFoundError(f"нет ip-ranges.json в {Path(data_dir) / 'raw' / 'ip-ranges'}")
    return found[-1]

def token(e: dict) -> str:
    return f"{e.get('eventSource') or ''}:{ct.event_name(e.get('eventName'))}"

def error_value(e: dict) -> str:
    return errors.error_class(e.get("errorCode")) or "none"

def read_only_value(e: dict) -> str:
    v = e.get("readOnly")
    if isinstance(v, str):
        v = {"true": True, "false": False}.get(v.lower())
    return "true" if v is True else "false" if v is False else "unknown"

def via_value(e: dict) -> str:
    inv = (e.get("userIdentity") or {}).get("invokedBy")
    return "none" if not inv else "lambda" if inv == _LAMBDA else "other"

def region_value(e: dict) -> str:
    r = e.get("awsRegion")
    return r if r in ("us-east-2", "us-east-1") else "other"

def address_value(e: dict, ranges: IpRanges) -> str:
    value = (e.get("sourceIPAddress") or "").strip()
    if not value:
        return "other"
    if value.startswith(_INTERNAL):
        return "internal"
    ip_kind = ranges.kind(value)
    if ip_kind is not None:
        return ip_kind
    return "service" if value.lower().endswith(_SERVICE_SUFFIX) else "other"

def client_value(e: dict) -> str:
    ua = (e.get("userAgent") or "").strip()
    if ua.startswith("["):
        ua = ua[1:].lstrip()
    if not ua:
        return "other"
    if ua.startswith(_INTERNAL):
        return "service"
    name = ua.split(None, 1)[0].split("/", 1)[0].lower().rstrip(",")
    if name in _SDK_PYTHON:
        return "boto3"
    if name == "aws-cli":
        return "aws-cli"
    if name == "mozilla" or name.endswith("console") or name.startswith("console.") or name == "signin.amazonaws.com":
        return "console"
    if name.endswith(_SERVICE_SUFFIX) or name in _SERVICE_AGENTS:
        return "service"
    return "other"

def time_values(t: datetime, prev: datetime | None) -> tuple[float, float, float, float]:
    dt = 0.0 if prev is None else min(max((t - prev).total_seconds(), 0.0), DT_CAP_S)
    angle = 2.0 * math.pi * (t.hour * 3600 + t.minute * 60 + t.second + t.microsecond / 1e6) / 86400.0
    return (math.log1p(dt) / _LOG_DT_CAP, math.sin(angle), math.cos(angle), 1.0 if t.weekday() >= 5 else 0.0)

def _categories(e: dict, ranges: IpRanges) -> tuple[int, ...]:
    values = (error_value(e), read_only_value(e), via_value(e), region_value(e), address_value(e, ranges),
              client_value(e))
    return tuple(codes[v] for codes, v in zip(_CODES, values))

@dataclass(frozen=True)
class Encoded:
    event_ids: tuple[str, ...]
    tokens: tuple[str, ...]
    cats: np.ndarray
    nums: np.ndarray

    def __len__(self) -> int:
        return len(self.tokens)

    def equals(self, other: "Encoded") -> bool:
        return (self.event_ids == other.event_ids and self.tokens == other.tokens
                and np.array_equal(self.cats, other.cats) and np.array_equal(self.nums, other.nums))

def encode(events: Sequence[dict], ranges: IpRanges) -> Encoded:
    cats = np.zeros((len(events), len(CATEGORICAL)), dtype=np.int64)
    nums = np.zeros((len(events), len(NUMERIC)), dtype=np.float32)
    prev = None
    for i, e in enumerate(events):
        t = actors.parse_time(e["eventTime"])
        cats[i] = _categories(e, ranges)
        nums[i] = time_values(t, prev)
        prev = t
    if not np.isfinite(nums).all():
        raise ValueError("признаки времени не конечны")
    return Encoded(tuple(e.get("eventID") or "" for e in events), tuple(token(e) for e in events), cats, nums)

def session_features(events: Sequence[dict], ranges: IpRanges, variant: str = filters.DEFAULT_VARIANT,
                     window: actors.HumanWindow | None = None) -> Encoded:
    return encode(filters.select(events, variant, window), ranges)
