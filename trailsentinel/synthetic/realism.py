from __future__ import annotations

import copy
import gzip
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

import numpy as np
from sqlalchemy import text
from sqlalchemy.engine import Connection

from ..features import encode, filters
from ..labels import actors, errors
from .batch import EVENTS_FILE, MANIFEST_FILE, agent_for, own_address
from .catalog import CALLS, Call, event_region
from .iamsim import SimCache
from .identity import Identity
from .outcomes import Inventory, decide, needs
from .render import render
from .samples import SAMPLE_CLASSES, SampleIndex, token_of
from .visibility import COLLECTED_REGIONS, TRAIL_REGION, VISIBLE, DataSelector, visibility
from .world import World, _function_name, _trail_name

__all__ = ["CALL_TOP", "CALL_SECTIONS", "ENVELOPE_SECTIONS", "THRESHOLDS", "Thresholds", "profile", "compare",
           "formats", "host_pattern", "host_region", "arn_shape", "message_template", "message_core", "outcome_of",
           "v1", "v2_regions", "v2_collection", "v3", "call_args", "identity_of", "Plan", "plan_session",
           "render_session", "feature_diff", "spearman", "compare_scores", "load_batch"]

S3 = "s3.amazonaws.com"
CALL_TOP = ("requestParameters", "responseElements", "resources", "additionalEventData", "errorCode", "errorMessage")
CALL_SECTIONS = ("call", "requestParameters", "responseElements", "resources", "additionalEventData")
ENVELOPE_SECTIONS = ("envelope", "userIdentity", "tlsDetails")
_TOP = ("call", "envelope")
REF_LIMIT = 200

@dataclass(frozen=True)
class Thresholds:
    feature_share: float = 0.05
    spearman: float = 0.95
    flips_share: float = 0.01

THRESHOLDS = Thresholds()

def _type(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict):
        return "dict"
    return type(v).__name__

def _flat(obj: Mapping, out: dict[str, str], prefix: str = "", depth: int = 1) -> None:
    for k, v in obj.items():
        path = f"{prefix}.{k}" if prefix else str(k)
        out[path] = _type(v)
        if depth > 1 and isinstance(v, dict):
            _flat(v, out, path, depth - 1)

def profile(e: Mapping) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {s: {} for s in CALL_SECTIONS + ENVELOPE_SECTIONS}
    for k, v in e.items():
        out["call" if k in CALL_TOP else "envelope"][k] = _type(v)
    if isinstance(e.get("userIdentity"), dict):
        _flat(e["userIdentity"], out["userIdentity"], depth=4)
    for s in ("tlsDetails", "requestParameters", "responseElements", "additionalEventData"):
        if isinstance(e.get(s), dict):
            _flat(e[s], out[s])
    for r in e.get("resources") or ():
        if isinstance(r, dict):
            _flat(r, out["resources"])
    return out

def compare(syn: Sequence[Mapping], ref: Sequence[Mapping], sections: Sequence[str]) -> dict[str, dict[str, int]]:
    seen: dict[str, dict[str, set[str]]] = {s: defaultdict(set) for s in sections}
    always: dict[str, set[str] | None] = {s: None for s in sections}
    for e in ref:
        p = profile(e)
        for s in sections:
            for path, t in p[s].items():
                seen[s][path].add(t)
            if s in _TOP or p[s]:
                always[s] = set(p[s]) if always[s] is None else always[s] & set(p[s])
    extra, missing, types = Counter(), Counter(), Counter()
    for e in syn:
        p = profile(e)
        for s in sections:
            for path, t in p[s].items():
                if path not in seen[s]:
                    extra[f"{s}:{path}"] += 1
                elif t not in seen[s][path]:
                    types[f"{s}:{path}:{t}→{'|'.join(sorted(seen[s][path]))}"] += 1
            if s in _TOP or p[s]:
                for path in (always[s] or set()) - set(p[s]):
                    missing[f"{s}:{path}"] += 1
    return {"extra": dict(sorted(extra.items())), "missing": dict(sorted(missing.items())),
            "types": dict(sorted(types.items()))}

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_S3_RID = re.compile(r"^[A-Z0-9]{16}$")
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_REGION = re.compile(r"\b[a-z]{2}(?:-gov)?-[a-z]+-\d\b")

def _id_kind(v: Any) -> str:
    s = str(v or "")
    if not s:
        return "none"
    if _UUID.match(s):
        return "uuid"
    if _S3_RID.match(s):
        return "s3-16"
    return f"other-{len(s)}"

def host_pattern(e: Mapping) -> str:
    host = str((e.get("tlsDetails") or {}).get("clientProvidedHostHeader") or "")
    if not host:
        return "none"
    rp = e.get("requestParameters")
    bucket = rp.get("bucketName") if isinstance(rp, dict) else None
    if bucket and host.startswith(f"{bucket}."):
        host = "<bucket>" + host[len(bucket):]
    return _REGION.sub("<region>", host)

def host_region(e: Mapping) -> str | None:
    host = str((e.get("tlsDetails") or {}).get("clientProvidedHostHeader") or "")
    if not host:
        return None
    m = _REGION.search(host)
    return m.group(0) if m else "us-east-1"

def formats(e: Mapping, account: str) -> dict[str, str]:
    ua = str(e.get("userAgent") or "")
    ip = str(e.get("sourceIPAddress") or "")
    return {
        "eventVersion": str(e.get("eventVersion")),
        "requestID": _id_kind(e.get("requestID")),
        "eventID": _id_kind(e.get("eventID")),
        "host": host_pattern(e),
        "userAgent": "brackets" if ua.startswith("[") else "plain",
        "address": ("ipv4" if _IPV4.match(ip) else "service" if ip.endswith(".amazonaws.com")
                    else "internal" if ip.startswith("AWS Internal") else "other"),
        "eventType": str(e.get("eventType")),
        "managementEvent": str(e.get("managementEvent")),
        "eventCategory": str(e.get("eventCategory")),
        "recipientAccountId": "own" if e.get("recipientAccountId") == account else "other",
    }

def outcome_of(e: Mapping) -> str:
    return errors.error_class(e.get("errorCode")) or "ok"

def _id_type(e: Mapping) -> str:
    return str((e.get("userIdentity") or {}).get("type"))

def identity_kind(e: Mapping) -> str:
    t = _id_type(e)
    if t == "AssumedRole":
        role = actors.role_of(e)
        return ("persona" if role.startswith(actors.PERSONA_PREFIX) else
                "user-role" if role == actors.USER_ROLE else "role")
    return "iam-user" if t == "IAMUser" else t

def _not_console(e: Mapping) -> bool:
    return encode.client_value(e) != "console"

def _by(records: Iterable[Mapping], key: Callable[[Mapping], Any]) -> dict[Any, list[Mapping]]:
    out: dict[Any, list[Mapping]] = defaultdict(list)
    for e in records:
        out[key(e)].append(e)
    return out

def _nonempty(d: Mapping[str, Mapping]) -> bool:
    return any(d.values())

def v1(syn: Sequence[Mapping], own: Sequence[Mapping], flaws: Sequence[Mapping], account: str) -> dict:
    own_nc = [e for e in own if _not_console(e)]
    fl_nc = [e for e in flaws if _not_console(e)]
    own_tok = _by(own_nc, token_of)
    own_src = _by(own_nc, lambda e: (e.get("eventSource"), e.get("eventCategory")))
    own_kind = _by(own_nc, identity_kind)
    fl_tok = _by(fl_nc, token_of)
    fl_kind = _by(fl_nc, identity_kind)
    calls, envelopes, idents, fmts = [], [], [], []
    for (tok, outc), es in sorted(_by(syn, lambda e: (token_of(e), outcome_of(e))).items()):
        ref = [e for e in own_tok.get(tok, ()) if outcome_of(e) == outc]
        source = "own"
        if not ref:
            ref, source = [e for e in fl_tok.get(tok, ()) if outcome_of(e) == outc], "flaws"
        if not ref:
            calls.append({"token": tok, "outcome": outc, "synthetic": len(es), "reference": "none", "refs": 0})
            continue
        diff = compare(es, ref, CALL_SECTIONS)
        calls.append({"token": tok, "outcome": outc, "synthetic": len(es), "reference": source, "refs": len(ref),
                      **diff, "ok": not _nonempty(diff)})
    for (src, cat), es in sorted(_by(syn, lambda e: (e.get("eventSource"), e.get("eventCategory"))).items()):
        ref = own_src.get((src, cat), [])
        diff = compare(es, ref, ("envelope", "tlsDetails")) if ref else {}
        envelopes.append({"source": src, "category": cat, "synthetic": len(es), "reference": "own" if ref else "none",
                          "refs": len(ref), **diff, "ok": bool(ref) and not _nonempty(diff)})
    for kind, es in sorted(_by(syn, identity_kind).items()):
        ref, source = own_kind.get(kind, []), "own"
        if not ref:
            ref, source = fl_kind.get(kind, []), "flaws"
        diff = compare(es, ref, ("userIdentity",)) if ref else {}
        idents.append({"identity": kind, "synthetic": len(es), "reference": source if ref else "none",
                       "refs": len(ref), **diff, "ok": bool(ref) and not _nonempty(diff)})
    for tok, es in sorted(_by(syn, token_of).items()):
        ref = own_tok.get(tok, [])
        level = "token"
        if not ref:
            ref = own_src.get((es[0].get("eventSource"), es[0].get("eventCategory")), [])
            level = "service"
        if not ref:
            fmts.append({"token": tok, "synthetic": len(es), "reference": "none"})
            continue
        known: dict[str, set[str]] = defaultdict(set)
        for e in ref:
            for k, v in formats(e, account).items():
                known[k].add(v)
        bad: Counter = Counter()
        for e in es:
            for k, v in formats(e, account).items():
                if v not in known[k]:
                    bad[f"{k}:{v}→{'|'.join(sorted(known[k]))}"] += 1
        fmts.append({"token": tok, "synthetic": len(es), "reference": f"own-{level}", "refs": len(ref),
                     "mismatch": dict(sorted(bad.items())), "ok": not bad})
    return {
        "summary": {
            "call_groups": len(calls), "call_ok": sum(1 for r in calls if r.get("ok")),
            "call_no_reference": sum(1 for r in calls if r["reference"] == "none"),
            "call_reference": dict(Counter(r["reference"] for r in calls)),
            "envelope_groups": len(envelopes), "envelope_ok": sum(1 for r in envelopes if r["ok"]),
            "identity_groups": len(idents), "identity_ok": sum(1 for r in idents if r["ok"]),
            "identity_reference": dict(Counter(r["reference"] for r in idents)),
            "format_tokens": len(fmts), "format_ok": sum(1 for r in fmts if r.get("ok")),
            "format_reference": dict(Counter(r["reference"] for r in fmts)),
        },
        "calls": [r for r in calls if not r.get("ok")],
        "envelopes": [r for r in envelopes if not r["ok"]],
        "identities": [r for r in idents if not r["ok"]],
        "formats": [r for r in fmts if not r.get("ok")],
    }

def v2_regions(records: Iterable[Mapping]) -> dict:
    pairs: Counter = Counter()
    bad: Counter = Counter()
    no_host = 0
    for e in records:
        hr = host_region(e)
        if hr is None:
            no_host += 1
            continue
        pairs[(token_of(e), host_pattern(e), e.get("awsRegion"))] += 1
        if hr != e.get("awsRegion"):
            bad[f"{token_of(e)}: {host_pattern(e)} → {e.get('awsRegion')}"] += 1
    by_token: dict[str, dict[str, int]] = defaultdict(dict)
    for (tok, host, region), n in sorted(pairs.items()):
        by_token[tok][f"{host} → {region}"] = n
    return {"records": sum(pairs.values()), "no_host": no_host, "mismatch": dict(sorted(bad.items())),
            "by_token": dict(by_token)}

def v2_collection(syn: Sequence[Mapping], selectors: Sequence[DataSelector], log_denied_data: bool,
                  manifest_invisible: Mapping[str, int]) -> dict:
    regions = Counter(e.get("awsRegion") for e in syn)
    outside = sum(n for r, n in regions.items() if r not in COLLECTED_REGIONS)
    data = [e for e in syn if e.get("eventCategory") == "Data"]
    data_bad = sum(1 for e in data if e.get("awsRegion") != TRAIL_REGION
                   or visibility(e, selectors, log_denied_data) != VISIBLE)
    iam_bad = sum(1 for e in syn if e.get("eventSource") == "iam.amazonaws.com" and e.get("awsRegion") != "us-east-1")
    return {"records": len(syn), "regions": dict(sorted(regions.items())), "outside_collected": outside,
            "data_events": len(data), "data_not_visible": data_bad, "iam_not_us_east_1": iam_bad,
            "invisible_in_manifest": dict(sorted(manifest_invisible.items())),
            "ok": outside == 0 and data_bad == 0 and iam_bad == 0}

_PRINCIPAL = re.compile(r"(User: )arn:aws[a-zA-Z-]*:[^\s]+")
_ARN = re.compile(r"arn:aws[a-zA-Z-]*:[a-z0-9-]*:[a-z0-9-]*:\d{0,12}:[^\s,;\"]*")
_ACCOUNT = re.compile(r"\b\d{12}\b")
_ACTION = re.compile(r"\b[a-z0-9-]+:[A-Z][A-Za-z0-9]*\b")
_NAMED = re.compile(r"(on resource: (?:role|user)) \S+")
_ENCODED = re.compile(r"(Encoded authorization failure message: )\S+")

def arn_shape(arn: str, service_level: bool = False) -> str:
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return "<arn>"
    _, partition, service, region, account, resource = parts
    m = re.match(r"^([A-Za-z0-9-]+)([/:])(.*)$", resource)
    if m and service_level:
        res = "<resource>"
    elif m:
        res = m.group(1) + m.group(2) + ("<name>" if m.group(3) else "")
    else:
        res = resource if resource in ("", "*") else "<name>"
    return f"arn:{partition}:{service}:{'<region>' if region else ''}:{'<account>' if account else ''}:{res}"

def _param_values(e: Mapping) -> list[str]:
    rp = e.get("requestParameters")
    if not isinstance(rp, dict):
        return []
    vals = {str(v) for v in rp.values() if isinstance(v, str) and len(v) >= 3}
    return sorted(vals, key=len, reverse=True)

def message_template(e: Mapping, service_level: bool = False) -> str:
    msg = e.get("errorMessage")
    if not msg:
        return ""
    s = str(msg)
    for v in _param_values(e):
        if not v.startswith("arn:"):
            s = s.replace(v, "<param>")
    s = _ENCODED.sub(r"\1<encoded>", s)
    s = _PRINCIPAL.sub(r"\1<principal>", s)
    s = _ARN.sub(lambda m: arn_shape(m.group(0), service_level), s)
    s = _NAMED.sub(r"\1 <name>", s)
    s = _ACCOUNT.sub("<account>", s)
    if service_level:
        s = _ACTION.sub("<action>", s)
    return s

def message_core(template: str) -> str:
    for sep in (" because ", " with an explicit deny"):
        i = template.find(sep)
        if i >= 0:
            template = template[:i]
    return template.rstrip(" .")

_LEVEL = {"own_token": "own", "flaws_token": "flaws", "own_service": "own-service", "flaws_service": "flaws-service"}

def _templates(records: Iterable[Mapping], service_level: bool = False) -> Counter:
    return Counter(message_template(e, service_level) for e in records)

def _match(syn_t: Counter, ref_t: Counter) -> str | None:
    if not ref_t:
        return None
    if set(syn_t) & set(ref_t):
        return "exact"
    if {message_core(t) for t in syn_t} & {message_core(t) for t in ref_t}:
        return "core"
    return "no"

def v3(syn: Sequence[Mapping], own: Sequence[Mapping], flaws: Sequence[Mapping], read_only: Mapping[str, bool]) -> dict:
    err = [e for e in syn if e.get("errorCode")]
    own_err = [e for e in own if e.get("errorCode")]
    fl_err = [e for e in flaws if e.get("errorCode")]
    own_tc = _by(own_err, lambda e: (token_of(e), e.get("errorCode")))
    fl_tc = _by(fl_err, lambda e: (token_of(e), e.get("errorCode")))
    own_sc = _by(own_err, lambda e: (e.get("eventSource"), e.get("errorCode")))
    fl_sc = _by(fl_err, lambda e: (e.get("eventSource"), e.get("errorCode")))
    rows = []
    for (tok, code), es in sorted(_by(err, lambda e: (token_of(e), e.get("errorCode"))).items()):
        src = es[0].get("eventSource")
        st, ss = _templates(es), _templates(es, True)
        m = {"own_token": _match(st, _templates(own_tc.get((tok, code), ()))),
             "flaws_token": _match(st, _templates(fl_tc.get((tok, code), ()))),
             "own_service": _match(ss, _templates(own_sc.get((src, code), ()), True)),
             "flaws_service": _match(ss, _templates(fl_sc.get((src, code), ()), True))}
        level = next((k for k in ("own_token", "flaws_token", "own_service", "flaws_service") if m[k] is not None), None)
        status = "no-reference" if level is None else f"{_LEVEL[level]}:{m[level]}"
        ref_t = _templates(own_tc.get((tok, code), ())) or _templates(fl_tc.get((tok, code), ()))
        rows.append({"token": tok, "code": code, "synthetic": len(es), "status": status, **m,
                     "synthetic_templates": [t for t, _ in st.most_common(2)],
                     "reference_templates": [t for t, _ in ref_t.most_common(2)]})
    codes = []
    ref_codes = defaultdict(set)
    for e in list(own_err) + list(fl_err):
        ref_codes[(token_of(e), errors.error_class(e.get("errorCode")))].add(e.get("errorCode"))
    for (tok, cls), es in sorted(_by(err, lambda e: (token_of(e), outcome_of(e))).items()):
        mine = sorted({e.get("errorCode") for e in es})
        known = sorted(ref_codes.get((tok, cls), set()))
        codes.append({"token": tok, "class": cls, "synthetic_codes": mine, "reference_codes": known,
                      "ok": None if not known else set(mine) <= set(known)})
    ro_rows = []
    own_tok, fl_tok = _by(own, token_of), _by(flaws, token_of)
    for tok, value in sorted(read_only.items()):
        want = "true" if value else "false"
        ov = Counter(encode.read_only_value(e) for e in own_tok.get(tok, ()))
        fv = Counter(encode.read_only_value(e) for e in fl_tok.get(tok, ()))
        known = {v for v in list(ov) + list(fv) if v != "unknown"}
        ro_rows.append({"token": tok, "catalog": want, "own": dict(sorted(ov.items())), "flaws": dict(sorted(fv.items())),
                        "ok": None if not known else known == {want}})
    return {
        "summary": {"groups": len(rows), "status": dict(sorted(Counter(r["status"] for r in rows).items())),
                    "code_groups": len(codes), "code_mismatch": sum(1 for r in codes if r["ok"] is False),
                    "code_no_reference": sum(1 for r in codes if r["ok"] is None),
                    "read_only_tokens": len(ro_rows), "read_only_mismatch": sum(1 for r in ro_rows if r["ok"] is False),
                    "read_only_no_reference": sum(1 for r in ro_rows if r["ok"] is None)},
        "messages": rows,
        "codes": [r for r in codes if r["ok"] is not True],
        "read_only": [r for r in ro_rows if r["ok"] is not True],
    }

def call_args(c: Call, e: Mapping, roles: Mapping[str, str], sandbox: str | None = None) -> dict | None:
    rp = e.get("requestParameters") if isinstance(e.get("requestParameters"), dict) else {}
    resp = e.get("responseElements") if isinstance(e.get("responseElements"), dict) else {}
    a: dict[str, Any] = {}
    kind = c.resource
    if c.source == S3 and kind in ("bucket", "object"):
        if not rp.get("bucketName"):
            return None
        a["bucket"] = rp["bucketName"]
        if kind == "object":
            if not rp.get("key"):
                return None
            a["key"] = rp["key"]
        if c.name == "ListObjects":
            a["prefix"] = rp.get("prefix") or ""
    elif kind == "function":
        if not rp.get("functionName"):
            return None
        a["function"] = _function_name(str(rp["functionName"]))
        if c.name.startswith("UpdateFunctionCode"):
            a["bucket"] = rp.get("s3Bucket") or sandbox or "unknown-bucket"
            a["key"] = rp.get("s3Key") or "artifacts/build.zip"
        if c.name.startswith("AddPermission"):
            a["statement_id"] = rp.get("statementId") or "statement"
    elif kind == "role":
        if not rp.get("roleName"):
            return None
        a["role"] = rp["roleName"]
        a["role_path"] = roles.get(a["role"], "/")
        if c.name == "GetRolePolicy":
            if not rp.get("policyName"):
                return None
            a["policy"] = rp["policyName"]
        if c.name == "CreateRole":
            a["role_id"] = (resp.get("role") or {}).get("roleId") or "AROAUNKNOWN0000000000"
        if rp.get("policyArn"):
            a["policy_arn"] = rp["policyArn"]
    elif kind == "user":
        if not rp.get("userName"):
            return None
        a["user"] = rp["userName"]
        a["user_id"] = (resp.get("user") or {}).get("userId") or "AIDAUNKNOWN0000000000"
        a["access_key_id"] = (resp.get("accessKey") or {}).get("accessKeyId") or "AKIAUNKNOWN000000000"
        if rp.get("policyArn"):
            a["policy_arn"] = rp["policyArn"]
    elif kind == "trail":
        name = rp.get("name") or rp.get("trailName")
        if not name:
            return None
        a["trail"] = _trail_name(str(name))
    elif kind == "log-group":
        if not rp.get("logGroupName"):
            return None
        a["log_group"] = rp["logGroupName"]
    elif kind == "key-pair":
        if not rp.get("keyName"):
            return None
        a["key_name"] = rp["keyName"]
    if c.token == "ec2.amazonaws.com:DescribeSecurityGroups":
        items = (rp.get("securityGroupIdSet") or {}).get("items") or []
        if items and isinstance(items[0], dict) and items[0].get("groupId"):
            a["group_id"] = items[0]["groupId"]
    elif c.token == "iam.amazonaws.com:ListPolicies":
        a["scope"] = rp.get("scope") or "Local"
    elif c.token == "ec2.amazonaws.com:DescribeInstanceTypes":
        items = (rp.get("instanceTypeSet") or {}).get("items") or []
        a["instance_types"] = [i.get("instanceType") for i in items if isinstance(i, dict) and i.get("instanceType")]
    elif c.token == "ec2.amazonaws.com:RunInstances":
        items = (rp.get("instancesSet") or {}).get("items") or [{}]
        a.update({"image_id": items[0].get("imageId") or "ami-0", "instance_type": rp.get("instanceType") or "t3.micro",
                  "count": items[0].get("minCount") or 1})
    return a

def identity_of(e: Mapping) -> tuple[str, Identity] | None:
    ui = e.get("userIdentity") or {}
    ctx = ui.get("sessionContext") or {}
    issuer = ctx.get("sessionIssuer") or {}
    if ui.get("type") != "AssumedRole" or not issuer.get("arn"):
        return None
    role = actors.role_of(e)
    if role.startswith(actors.PERSONA_PREFIX):
        kind, name = "persona", role.removeprefix(actors.PERSONA_PREFIX)
    elif role == actors.USER_ROLE:
        kind, name = "user", "user"
    else:
        return None
    created = (ctx.get("attributes") or {}).get("creationDate")
    start = actors.parse_time(created or e["eventTime"])
    return name, Identity(kind, name, issuer["arn"], copy.deepcopy(ui), start, None)

@dataclass
class Plan:
    session_id: str
    group: str
    events: list[dict]
    items: list[tuple[int, Call, dict, str, Identity, str]] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)

def plan_session(session_id: str, group: str, events: list[dict], roles: Mapping[str, str], sandbox: str | None,
                 client_region: str = "us-east-2") -> Plan:
    p = Plan(session_id, group, events)
    for i, e in enumerate(events):
        if filters.kind(e) != "direct":
            continue
        c = CALLS.get(token_of(e))
        if c is None:
            p.skipped["not-in-catalog"] += 1
            continue
        who = identity_of(e)
        if who is None:
            p.skipped["identity"] += 1
            continue
        args = call_args(c, e, roles, sandbox)
        if args is None:
            p.skipped["no-args"] += 1
            continue
        p.items.append((i, c, args, who[0], who[1], event_region(c, client_region, args)))
    return p

def plan_needs(p: Plan, account: str) -> list[tuple[str, str, str, str]]:
    return [n for _, c, args, _, who, region in p.items for n in needs(c, args, who, region, account)]

def render_session(p: Plan, start_world: World, end_world: World, cache: SimCache, account: str, seed: str,
                   client_region: str = "us-east-2") -> tuple[list[dict], dict]:
    rng = random.Random(f"{seed}:{p.session_id}")
    out = list(p.events)
    outcomes_c, samples_c = Counter(), Counter()
    address: tuple[str, str] | None = None
    for i, c, args, name, who, region in p.items:
        e = p.events[i]
        t = actors.parse_time(e["eventTime"])
        if address is None:
            address = own_address(start_world, name, p.events, "boto3", rng)
        args = dict(args)
        inv = copy.deepcopy(end_world.inventory)
        if "bucket" in args:
            live = end_world.objects_at(t, args["bucket"])
            inv.objects = {args["bucket"]: set(live)}
            if "key" in args:
                args.setdefault("size", live.get(args["key"], 0))
        outcome = decide(c, args, who, region, account, cache, inv, scp_arn=end_world.scp_arn, rng=rng)
        sample, how = start_world.samples.for_call(c, rng)
        out[i] = render(c, args, sample=sample, same_token=(how == "token"), identity_ui=who.user_identity, t=t,
                        client_region=client_region, source_ip=address[0],
                        user_agent=agent_for(address[1], c.token), outcome=outcome, account=account, rng=rng)
        outcomes_c[errors.error_class(outcome.error_code) or "ok"] += 1
        samples_c[how] += 1
    return out, {"outcomes": outcomes_c, "samples": samples_c, "positions": [i for i, *_ in p.items]}

def feature_diff(orig: Sequence[dict], new: Sequence[dict], positions: Sequence[int], ranges: encode.IpRanges,
                 variant: str) -> dict:
    allowed = filters.VARIANT_KINDS[variant]
    io = [i for i, e in enumerate(orig) if filters.kind(e) in allowed]
    inew = [i for i, e in enumerate(new) if filters.kind(e) in allowed]
    names = [n for n, _ in encode.CATEGORICAL]
    if io != inew:
        return {"kind_changed": True, "events": 0, "diff": {n: 0 for n in names}, "pairs": {}, "num_max": 0.0}
    eo, en = encode.encode([orig[i] for i in io], ranges), encode.encode([new[i] for i in io], ranges)
    row = {i: j for j, i in enumerate(io)}
    diff: Counter = Counter()
    pairs: Counter = Counter()
    num_max = 0.0
    n = 0
    for pos in positions:
        if pos not in row:
            continue
        j = row[pos]
        n += 1
        for k, name in enumerate(names):
            a, b = int(eo.cats[j, k]), int(en.cats[j, k])
            if a != b:
                values = dict(encode.CATEGORICAL)[name]
                diff[name] += 1
                pairs[f"{name}:{values[a - 1]}→{values[b - 1]}"] += 1
        num_max = max(num_max, float(np.abs(eo.nums[j] - en.nums[j]).max()))
    return {"kind_changed": False, "events": n, "diff": {k: diff[k] for k in names}, "pairs": dict(pairs),
            "num_max": num_max}

def _rank(v: np.ndarray) -> np.ndarray:
    order = np.argsort(v, kind="mergesort")
    ranks = np.empty(len(v), dtype=float)
    sv = v[order]
    i = 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and sv[j + 1] == sv[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return ranks

def spearman(x: Sequence[float], y: Sequence[float]) -> float | None:
    a, b = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
    if len(a) < 3:
        return None
    ra, rb = _rank(a), _rank(b)
    if ra.std() == 0 or rb.std() == 0:
        return None
    return float(np.corrcoef(ra, rb)[0, 1])

def compare_scores(orig: Sequence[float], new: Sequence[float], alarm: Callable[[float], bool]) -> dict:
    pairs = [(a, b) for a, b in zip(orig, new) if not (np.isnan(a) or np.isnan(b))]
    if not pairs:
        return {"pairs": 0, "nan": len(orig)}
    a, b = np.array([p[0] for p in pairs]), np.array([p[1] for p in pairs])
    d = np.abs(a - b)
    flips = sum(1 for x, y in pairs if alarm(x) != alarm(y))
    return {"pairs": len(pairs), "nan": len(orig) - len(pairs), "spearman": spearman(a, b),
            "mean_abs_diff": float(d.mean()), "max_abs_diff": float(d.max()), "equal_share": float((d == 0).mean()),
            "flips": flips, "flips_share": flips / len(pairs)}

def load_batch(data_dir: Path, batch: str) -> tuple[list[dict], dict]:
    d = Path(data_dir) / "synthetic" / batch
    manifest = json.loads((d / MANIFEST_FILE).read_text(encoding="utf-8"))
    raw = gzip.decompress((d / EVENTS_FILE).read_bytes())
    if hashlib.sha256(raw).hexdigest() != manifest["events_sha256"]:
        raise ValueError(f"партия {batch} не совпадает с манифестом по sha256")
    return json.loads(raw)["Records"], manifest

_OWN_REFS = text("""
    SELECT raw FROM (
        SELECT raw, row_number() OVER (PARTITION BY event_source, event_name_base, coalesce(error_code, '')
                                       ORDER BY event_time DESC, event_id COLLATE "C") AS rn
        FROM events
        WHERE dataset = 'own' AND invoked_by IS NULL AND coalesce(source_ip, '') NOT LIKE '%.amazonaws.com'
          AND actor_class = ANY(:classes) AND event_source = ANY(:sources)
    ) x WHERE rn <= :limit
""")

_FLAWS_REFS = text("""
    SELECT raw FROM (
        SELECT raw, row_number() OVER (PARTITION BY event_source, event_name_base, coalesce(error_code, '')
                                       ORDER BY event_time, event_id COLLATE "C") AS rn
        FROM events
        WHERE dataset = 'flaws' AND event_source = ANY(:sources)
          AND event_source || ':' || event_name_base = ANY(:tokens)
    ) x WHERE rn <= :limit
""")

_SOURCES = text("""
    SELECT e.event_category AS category, e.aws_region AS region, e.event_source = 'iam.amazonaws.com' AS iam,
           s.srcs, count(*) AS n
    FROM events e
    CROSS JOIN LATERAL (
        SELECT string_agg(DISTINCT CASE WHEN es.source LIKE 'trail%' THEN 'trail' ELSE es.source END, '+') AS srcs
        FROM event_sources es WHERE es.dataset = e.dataset AND es.event_id = e.event_id) s
    WHERE e.dataset = 'own'
    GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4
""")

def load_refs(conn: Connection, tokens: Sequence[str], limit: int = REF_LIMIT) -> tuple[list[dict], list[dict]]:
    sources = sorted({t.split(":", 1)[0] for t in tokens})
    own = [r.raw for r in conn.execute(_OWN_REFS, {"classes": list(SAMPLE_CLASSES), "sources": sources,
                                                   "limit": limit})]
    flaws = [r.raw for r in conn.execute(_FLAWS_REFS, {"sources": sources, "tokens": list(tokens), "limit": limit})]
    return own, flaws

def sources_profile(conn: Connection) -> list[dict]:
    return [{"category": r.category, "region": r.region, "iam": bool(r.iam), "sources": r.srcs, "events": r.n}
            for r in conn.execute(_SOURCES)]

def _threshold(validation: dict, score: str) -> float | None:
    try:
        return float(validation[score]["session"]["fpr_0.01"]["threshold"])
    except (KeyError, TypeError):
        return None

@dataclass
class LoadedModel:
    name: str
    scorer: Callable[[encode.Encoded], Any]
    alarms: dict[str, Callable[[float], bool]]
    thresholds: dict[str, float]

def load_models(models_dir: Path, slice_sha: str, variant: str, voc) -> list[LoadedModel]:
    from ..models import rules, run
    out = []
    for d in sorted(p for p in Path(models_dir).iterdir() if (p / "manifest.json").exists()):
        manifest = run.read_manifest(d)
        params = manifest["content"]["params"]
        if params["variant"] != variant:
            continue
        saved = run.load_saved(d, manifest, slice_sha, voc)
        if params["model"] == "rules":
            alarms = {k: (lambda v, m=m: v >= m) for k, m in rules.DECISION.items()}
            out.append(LoadedModel(d.name, saved.score, alarms,
                                   {k: float(v) for k, v in rules.DECISION.items()}))
            continue
        thr = {s: _threshold(saved.validation, s) for s in saved.validation}
        alarms = {s: (lambda v, t=t: t is not None and v > t) for s, t in thr.items()}
        out.append(LoadedModel(d.name, saved.score, alarms, {s: t for s, t in thr.items() if t is not None}))
    return out

def thresholds_json() -> dict:
    return asdict(THRESHOLDS)

def _group(p: Plan) -> str:
    return "human" if p.group == "human" else "persona"

def v4(plans: Sequence[Plan], start_world: World, end_world: World, cache: SimCache, account: str, seed: str,
       ranges: encode.IpRanges, variant: str, models: Sequence[LoadedModel],
       thresholds: Thresholds = THRESHOLDS) -> dict:
    names = [n for n, _ in encode.CATEGORICAL]
    feat = {g: {"events": 0, "diff": Counter(), "pairs": Counter(), "kind_changed": 0, "num_max": 0.0}
            for g in ("persona", "human")}
    cover = {g: {"sessions": 0, "affected": 0, "rendered": 0} for g in ("persona", "human")}
    skipped, outcomes_c, samples_c = Counter(), Counter(), Counter()
    scores: dict[tuple[str, str, str], tuple[list[float], list[float]]] = defaultdict(lambda: ([], []))
    for p in plans:
        g = _group(p)
        cover[g]["sessions"] += 1
        skipped.update(p.skipped)
        enc_o = encode.encode(filters.select(p.events, variant), ranges)
        if not p.items:
            continue
        new, info = render_session(p, start_world, end_world, cache, account, seed)
        cover[g]["affected"] += 1
        cover[g]["rendered"] += len(p.items)
        outcomes_c.update(info["outcomes"])
        samples_c.update(info["samples"])
        fd = feature_diff(p.events, new, info["positions"], ranges, variant)
        f = feat[g]
        f["kind_changed"] += int(fd["kind_changed"])
        f["events"] += fd["events"]
        f["diff"].update(fd["diff"])
        f["pairs"].update(fd["pairs"])
        f["num_max"] = max(f["num_max"], fd["num_max"])
        enc_n = encode.encode(filters.select(new, variant), ranges)
        for m in models:
            so, sn = m.scorer(enc_o), m.scorer(enc_n)
            for k in so.session:
                xs, ys = scores[(g, m.name, k)]
                xs.append(so.session[k])
                ys.append(sn.session[k])
    features = {}
    for g, f in feat.items():
        n = f["events"]
        features[g] = {"events": n, "kind_changed_sessions": f["kind_changed"], "num_max_abs_diff": f["num_max"],
                       "share": {k: (f["diff"][k] / n if n else None) for k in names},
                       "pairs": dict(sorted(f["pairs"].items(), key=lambda x: (-x[1], x[0])))}
    by_model = {m.name: m for m in models}
    score_rows: dict[str, dict[str, dict]] = {"persona": {}, "human": {}}
    for (g, mname, k), (xs, ys) in sorted(scores.items()):
        alarm = by_model[mname].alarms.get(k, lambda v: False)
        score_rows[g][f"{mname}:{k}"] = {**compare_scores(xs, ys, alarm),
                                         "threshold": by_model[mname].thresholds.get(k)}
    fails = []
    fp = features["persona"]
    for k, share in fp["share"].items():
        if share is not None and share > thresholds.feature_share:
            fails.append(f"признак {k}: доля расхождений {share:.3f} > {thresholds.feature_share}")
    if fp["num_max_abs_diff"] > 0:
        fails.append(f"числовые признаки: разница {fp['num_max_abs_diff']}")
    if fp["kind_changed_sessions"]:
        fails.append(f"вид события изменился в {fp['kind_changed_sessions']} сессиях")
    for key, r in score_rows["persona"].items():
        rho = r.get("spearman")
        if r.get("pairs") and rho is None and r.get("equal_share") != 1.0:
            fails.append(f"{key}: корреляция не определена при разных оценках")
        if rho is not None and rho < thresholds.spearman:
            fails.append(f"{key}: Спирмен {rho:.3f} < {thresholds.spearman}")
        if r.get("pairs") and r["flips_share"] > thresholds.flips_share:
            fails.append(f"{key}: смена решения {r['flips']} из {r['pairs']} > {thresholds.flips_share:.0%}")
    return {"thresholds": asdict(thresholds), "coverage": cover, "skipped": dict(sorted(skipped.items())),
            "outcomes": dict(sorted(outcomes_c.items())), "samples": dict(sorted(samples_c.items())),
            "features": features, "scores": score_rows,
            "verdict": {"persona": "pass" if not fails else "fail", "failures": fails}}

def _v4_inputs(conn: Connection, data: Path, slice_name: str, part: str, variant: str, models_dir: Path | None):
    from ..features import slices
    from ..models.run import _ip_ranges
    from .visibility import load_selectors
    from .world import load_world
    path = data / "slices" / slice_name
    manifest, parts = slices.read(path)
    voc = slices.read_vocab(path, manifest, variant)
    ranges = _ip_ranges(manifest)
    p = manifest["content"]["params"]
    bounds = {"train": (p["t0"], p["train_end"]), "validation": (p["train_end"], p["val_end"]),
              "test": (p["val_end"], p["cut"])}
    start, end = (actors.parse_time(x) for x in bounds[part])
    sessions = parts[part]
    ids = [eid for s in sessions for eid, _, _ in s.events]
    raw = {r.event_id: (r.raw, r.raw_sha256) for r in conn.execute(slices.RAW_SQL, {"dataset": "own", "ids": ids})}
    events: list[tuple[slices.SliceSession, list[dict]]] = []
    for s in sessions:
        es = []
        for eid, sha, kind in s.events:
            got = raw.get(eid)
            if got is None or got[1] != sha or filters.kind(got[0]) != kind:
                raise ValueError(f"событие среза пропало или изменилось: {eid}")
            es.append(got[0])
        events.append((s, es))
    selectors = load_selectors()
    start_world = load_world(conn, start, start, selectors)
    end_world = load_world(conn, start, end, selectors)
    models = load_models(models_dir or data / "models" / slice_name, manifest["slice_sha256"], variant, voc)
    info = {"slice": slice_name, "slice_sha256": manifest["slice_sha256"], "part": part, "variant": variant,
            "start": bounds[part][0], "end": bounds[part][1], "samples_until": bounds[part][0],
            "samples": len(start_world.samples.records), "models": [m.name for m in models]}
    return events, start_world, end_world, ranges, models, info

def main(args) -> int:
    from ..store import db
    from .iamsim import CACHE_FILE, ensure
    from .visibility import load_selectors
    data = Path(args.data_dir)
    try:
        if args.slice and not (args.profile or args.offline):
            raise ValueError("для V4 (--slice) нужен --profile или --offline")
        records, manifest = load_batch(data, args.batch)
        malicious = {i for sc in manifest["scenarios"] for i in sc["malicious"]}
        syn = [e for e in records if e["eventID"] in malicious]
        engine = db.make_engine()
        try:
            with engine.connect() as conn:
                conn.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                own, flaws = load_refs(conn, sorted(CALLS))
                src = sources_profile(conn)
                v4_in = (_v4_inputs(conn, data, args.slice, args.part, args.variant, args.models)
                         if args.slice else None)
                conn.rollback()
        finally:
            engine.dispose()
        accounts = {e.get("recipientAccountId") for e in own if e.get("recipientAccountId")}
        if len(accounts) != 1:
            raise ValueError(f"в настоящих записях должен быть один аккаунт, найдено: {len(accounts)}")
        account = accounts.pop()
        own_catalog = [e for e in own if token_of(e) in CALLS]
        cfg = manifest["config"]
        invisible = {k.split(":", 1)[1]: v for k, v in manifest["totals"].items() if k.startswith("invisible:")}
        report: dict[str, Any] = {
            "batch": args.batch, "events_sha256": manifest["events_sha256"], "malicious": len(syn),
            "references": {"own": len(own), "own_catalog": len(own_catalog), "flaws": len(flaws), "limit": REF_LIMIT},
            "v1": v1(syn, own, flaws, account),
            "v2": {"regions_own": v2_regions(own_catalog), "regions_synthetic": v2_regions(syn),
                   "collection": v2_collection(syn, load_selectors(), bool(cfg.get("log_denied_data", True)),
                                               invisible),
                   "sources_own": src},
            "v3": v3(syn, own, flaws, {t: c.read_only for t, c in CALLS.items()}),
        }
        if v4_in is not None:
            events, start_world, end_world, ranges, models, info = v4_in
            plans = [plan_session(s.session_id, s.group, es, end_world.roles, end_world.sandbox_bucket())
                     for s, es in events]
            cache = SimCache.load(data / CACHE_FILE)
            sim = None
            if not args.offline:
                from .run import _simulator
                sim = _simulator(args.profile)
            requests = ensure(cache, sim, [n for p in plans for n in plan_needs(p, account)])
            report["v4"] = {**info, "iam_requests": requests,
                            **v4(plans, start_world, end_world, cache, account, str(args.seed), ranges, args.variant,
                                 models)}
    except (OSError, KeyError, ValueError, LookupError) as exc:
        print(json.dumps({"status": "error", "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 1
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                  encoding="utf-8")
    summary = {"status": "ok", "action": "realism", "batch": args.batch, "malicious": len(syn),
               "v1": report["v1"]["summary"], "v2": {"own_region_mismatch": len(report["v2"]["regions_own"]["mismatch"]),
                                                     "synthetic_region_mismatch":
                                                         len(report["v2"]["regions_synthetic"]["mismatch"]),
                                                     "collection_ok": report["v2"]["collection"]["ok"]},
               "v3": report["v3"]["summary"]}
    if "v4" in report:
        summary["v4"] = {"verdict": report["v4"]["verdict"]["persona"], "coverage": report["v4"]["coverage"],
                         "iam_requests": report["v4"]["iam_requests"]}
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0
