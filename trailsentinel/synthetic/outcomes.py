from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field
from typing import Any, Mapping

from .catalog import Call, call, denied_code, deny_resource, resource_arn
from .iamsim import SimCache, SimResult, sim_key
from .identity import Identity
from .render import SUCCESS, Outcome

__all__ = ["DRY_RUN_MESSAGE", "ENCODED_LENGTH", "Inventory", "deny_reason", "deny_message", "encoded_message",
           "decide", "needs"]

DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."
ENCODED_LENGTH = (527, 680)
_EC2 = "ec2.amazonaws.com"
_S3 = "s3.amazonaws.com"
_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

@dataclass
class Inventory:
    buckets: set[str] = field(default_factory=set)
    objects: dict[str, set[str]] = field(default_factory=dict)
    functions: set[str] = field(default_factory=set)
    roles: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    trails: set[str] = field(default_factory=set)
    log_groups: set[str] = field(default_factory=set)
    security_groups: set[str] = field(default_factory=set)

    def exists(self, c: Call, args: Mapping[str, Any]) -> bool | None:
        kind = c.resource
        if kind == "bucket":
            return args["bucket"] in self.buckets
        if kind == "object":
            return args["bucket"] in self.buckets and args["key"] in self.objects.get(args["bucket"], set())
        if kind == "function":
            return args["function"] in self.functions
        if kind == "role":
            return None if c.name == "CreateRole" else args["role"] in self.roles
        if kind == "user":
            return None if c.name == "CreateUser" else args["user"] in self.users
        if kind == "trail":
            return args["trail"] in self.trails
        if kind == "log-group":
            return args["log_group"] in self.log_groups
        if kind == "security-group":
            return args["group_id"] in self.security_groups
        return None

    def apply(self, c: Call, args: Mapping[str, Any]) -> None:
        if c.name == "CreateUser":
            self.users.add(args["user"])
        elif c.name == "CreateRole":
            self.roles.add(args["role"])

def _resource_clause(c: Call, resource: str) -> str:
    return f" on resource: {resource}" if c.deny_resource else ""

def deny_reason(r: SimResult, action: str, boundary_arn: str | None, scp_arn: str | None) -> str:
    boundary_name = (boundary_arn or "").rsplit("/", 1)[-1]
    from_boundary = bool(boundary_name) and boundary_name in r.policies
    identity_allows = any(p != boundary_name for p in r.policies)
    if r.orgs_allowed is False:
        return "with an explicit deny in a service control policy" + (f": {scp_arn}" if scp_arn else "")
    if r.decision == "explicitDeny":
        if r.boundary_allowed is False and (from_boundary or not identity_allows):
            return "with an explicit deny in a permissions boundary" + (f": {boundary_arn}" if boundary_arn else "")
        return "with an explicit deny in an identity-based policy"
    if r.boundary_allowed is False and identity_allows:
        return f"because no permissions boundary allows the {action} action"
    return f"because no identity-based policy allows the {action} action"

def encoded_message(rng: random.Random | None, seed: str) -> str:
    if rng is None:
        rng = random.Random(hashlib.sha256(seed.encode()).hexdigest())
    n = rng.randint(*ENCODED_LENGTH)
    return "".join(rng.choice(_B64URL) for _ in range(n))

def deny_message(c: Call, caller_arn: str, resource: str, reason: str, encoded: str | None = None, *,
                 known_object: bool = False) -> str:
    if c.source == _S3:
        if not known_object:
            return "Access Denied"
        resource = f'"{resource}"'
    text = f"User: {caller_arn} is not authorized to perform: {c.action}{_resource_clause(c, resource)} {reason}"
    if c.source == _EC2:
        if c.name == "DescribeInstances" and reason.startswith("because "):
            return f"You are not authorized to perform this operation. {text}"
        tail = f" Encoded authorization failure message: {encoded}" if encoded else ""
        return f"You are not authorized to perform this operation. {text}.{tail}"
    return text

def decide(c: Call, args: Mapping[str, Any], who: Identity, region: str, account: str, cache: SimCache,
           inventory: Inventory, *, dry_run: bool = False, scp_arn: str | None = None,
           rng: random.Random | None = None) -> Outcome:
    if c.action is None:
        return SUCCESS
    res_arn = resource_arn(c, args, region, account)
    r = cache.get(sim_key(who.principal_arn, c.action, res_arn, region))
    if r is None:
        raise LookupError(f"нет решения симулятора: {c.action} на {res_arn} ({who.principal_arn}, {region})")
    known_object = False
    if c.name == "GetObject":
        known_object = inventory.exists(c, args) is True
        check_key = r.allowed or args["bucket"] in inventory.buckets
        if not known_object and check_key and r.decision != "explicitDeny" and r.orgs_allowed is not False:
            return _missing_object(c, args, who, region, account, cache)
    if not r.allowed or r.orgs_allowed is False:
        reason = deny_reason(r, c.action, cache.boundary_of(who.principal_arn), scp_arn)
        encoded = (encoded_message(rng, f"{who.arn}|{c.action}|{res_arn}|{region}")
                   if c.source == _EC2 and not c.read_only else None)
        message = deny_message(c, who.arn, deny_resource(c, args, region, account), reason, encoded,
                               known_object=known_object and who.user_identity.get("accountId") == account)
        return Outcome(denied_code(c), message, 403)
    if dry_run and c.dry_run:
        return Outcome("Client.DryRunOperation", DRY_RUN_MESSAGE, 412)
    if inventory.exists(c, args) is False and c.not_found:
        code, template = c.not_found
        return Outcome(code, template.format(**{**args, "region": region, "account": account}), 404)
    return SUCCESS

def _missing_object(c: Call, args: Mapping[str, Any], who: Identity, region: str, account: str,
                    cache: SimCache) -> Outcome:
    lb = call("s3.amazonaws.com:ListObjects")
    listing = cache.get(sim_key(who.principal_arn, lb.action, resource_arn(lb, args, region, account), region))
    if listing is None:
        raise LookupError(f"нет решения симулятора: s3:ListBucket на {args['bucket']} ({who.principal_arn})")
    if not listing.allowed or listing.orgs_allowed is False:
        return Outcome("AccessDenied", "Access Denied", 403)
    code, template = c.not_found
    return Outcome(code, template.format(**{**args, "region": region, "account": account}), 404)

def needs(c: Call, args: Mapping[str, Any], who: Identity, region: str, account: str) -> list[tuple[str, str, str, str]]:
    if c.action is None:
        return []
    out = [(who.principal_arn, c.action, resource_arn(c, args, region, account), region)]
    if c.name == "GetObject":
        lb = call("s3.amazonaws.com:ListObjects")
        out.append((who.principal_arn, lb.action, resource_arn(lb, args, region, account), region))
    return out
