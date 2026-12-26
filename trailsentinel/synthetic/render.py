from __future__ import annotations

import base64
import copy
import random
import re
import string
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Mapping

from ..labels import errors
from .catalog import PARAMS_ON_DENY, Call, Ctx, event_region, iso
from .identity import uuid4

__all__ = ["Outcome", "SUCCESS", "DROP_FIELDS", "host_header", "request_id", "render"]

DROP_FIELDS = ("sharedEventID", "vpcEndpointId", "vpcEndpointAccountId", "sessionCredentialFromConsole",
               "edgeDeviceDetails", "insightDetails", "addendum", "errorCode", "errorMessage", "serviceEventDetails",
               "additionalEventData", "resources")
_S3 = "s3.amazonaws.com"
_STS = "sts.amazonaws.com"
_RID = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_ALNUM = string.ascii_letters + string.digits
_TLS = {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256"}
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UPPER_ID = re.compile(r"^[A-Z0-9]+$")

@dataclass(frozen=True)
class Outcome:
    error_code: str | None = None
    error_message: str | None = None
    http_status: int = 200

    @property
    def ok(self) -> bool:
        return self.error_code is None

SUCCESS = Outcome()

def host_header(c: Call, region: str, args: Mapping[str, Any]) -> str:
    svc = c.source.split(".", 1)[0]
    if c.source == _S3:
        if args.get("bucket") and not c.path_style:
            return f"{args['bucket']}.s3.{region}.amazonaws.com"
        return f"s3.{region}.amazonaws.com"
    if c.scope == "global":
        return f"{svc}.amazonaws.com"
    if c.scope == "sts" and args.get("sts_global"):
        return "sts.amazonaws.com"
    return f"{svc}.{region}.amazonaws.com"

def request_id(c: Call | None, rng: random.Random, like: str | None = None) -> str:
    if like and _UUID.match(like):
        return uuid4(rng)
    if like and _UPPER_ID.match(like):
        return "".join(rng.choice(_RID) for _ in range(len(like)))
    if c is not None and c.source == _S3:
        return "".join(rng.choice(_RID) for _ in range(16))
    return uuid4(rng)

_S3_DEFAULT_KEYS = ("SignatureVersion", "CipherSuite", "bytesTransferredIn", "AuthenticationMethod", "x-amz-id-2",
                    "bytesTransferredOut", "httpStatusCode", "startTime", "endTime")

def _s3_extra(c: Call, args: Mapping[str, Any], outcome: Outcome, t: datetime, cipher: str,
              rng: random.Random, sample_aed: Mapping[str, Any] | None) -> dict:
    size = int(args.get("size", 0) or 0)
    ok_get = outcome.ok and c.name == "GetObject"
    start = int(t.timestamp() * 1000) + rng.randrange(0, 900)
    turn = rng.randrange(8, 60)
    values = {"SignatureVersion": "SigV4", "CipherSuite": cipher, "bytesTransferredIn": 0,
              "AuthenticationMethod": "AuthHeader",
              "x-amz-id-2": "".join(rng.choice(_B64) for _ in range(76)),
              "bytesTransferredOut": (size + rng.randrange(0, 40)) if ok_get else rng.randrange(180, 700),
              "httpStatusCode": outcome.http_status, "startTime": start, "endTime": start + turn,
              "turnAroundTime": turn}
    keys = list(sample_aed) if sample_aed else list(_S3_DEFAULT_KEYS) + (["turnAroundTime"] if c.data else [])
    out = {k: values[k] for k in keys if k in values}
    if ok_get:
        out.update(objectSize=size, turnAroundTime=turn)
    elif c.name == "GetObject":
        out.pop("turnAroundTime", None)
    out.setdefault("httpStatusCode", outcome.http_status)
    return out

def _sts_extra(args: Mapping[str, Any], region: str, t: datetime, rng: random.Random,
               sample_aed: Mapping[str, Any]) -> dict:
    ms = int(t.timestamp() * 1000) + rng.randrange(0, 900)
    tag = "".join(rng.choice(_ALNUM) for _ in range(8))
    values = {"RequestDetails": {"endpointType": "global" if args.get("sts_global") else "regional",
                                 "awsServingRegion": region},
              "ExtendedRequestId": base64.b64encode(f"1:{region}:S:{ms}:R:{tag}".encode()).decode()}
    return {k: values[k] for k in sample_aed if k in values}

def render(c: Call, args: Mapping[str, Any], *, sample: dict | None, same_token: bool, identity_ui: dict,
           t: datetime, client_region: str, source_ip: str, user_agent: str, outcome: Outcome, account: str,
           rng: random.Random) -> dict:
    region = event_region(c, client_region, args)
    base = sample or {}
    sample_aed = base.get("additionalEventData") if same_token else None
    e = copy.deepcopy(base)
    for k in DROP_FIELDS:
        e.pop(k, None)
    x = Ctx(account, region, t, rng, base.get("requestParameters") if same_token else None,
            base.get("responseElements") if same_token else None)
    tls = dict(_TLS)
    tls.update({k: v for k, v in (base.get("tlsDetails") or {}).items() if k != "clientProvidedHostHeader"})
    tls["clientProvidedHostHeader"] = host_header(c, region, args)
    params = c.params(args, x) if c.params else None
    if errors.error_class(outcome.error_code) == "denied" and c.source not in PARAMS_ON_DENY:
        params = None
    e.update({
        "eventVersion": base.get("eventVersion") or "1.11",
        "userIdentity": copy.deepcopy(identity_ui),
        "eventTime": iso(t),
        "eventSource": c.source,
        "eventName": c.name,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userAgent": f"[{user_agent}]" if c.source == _S3 else user_agent,
        "requestParameters": params,
        "responseElements": c.response(args, x) if (c.response and outcome.ok) else None,
        "requestID": request_id(c, rng, base.get("requestID") if base.get("eventSource") == c.source else None),
        "eventID": uuid4(rng),
        "readOnly": c.read_only,
        "eventType": "AwsApiCall",
        "managementEvent": not c.data,
        "recipientAccountId": account,
        "eventCategory": "Data" if c.data else "Management",
        "tlsDetails": tls,
    })
    if not outcome.ok:
        e["errorCode"] = outcome.error_code
        if outcome.error_message is not None:
            e["errorMessage"] = outcome.error_message
    trail_denied = c.name == "GetTrailStatus" and outcome.error_code == "AccessDenied"
    if c.resources and (outcome.ok or c.resources_on_error) and not trail_denied:
        e["resources"] = c.resources(args, x)
    if c.source == _S3:
        if c.name == "GetObject":
            (e["userIdentity"].get("sessionContext") or {}).pop("signInSessionArn", None)
        e["additionalEventData"] = _s3_extra(c, args, outcome, t, tls["cipherSuite"], rng, sample_aed)
    elif c.source == _STS and isinstance(sample_aed, dict) and sample_aed:
        e["additionalEventData"] = _sts_extra(args, region, t, rng, sample_aed)
    return e

def jitter(t: datetime, rng: random.Random, low: float, high: float) -> datetime:
    return t + timedelta(seconds=rng.uniform(low, high))
