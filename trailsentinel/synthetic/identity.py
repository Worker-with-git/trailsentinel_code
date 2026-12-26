from __future__ import annotations

import copy
import random
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..sessions import key_of_event
from .catalog import iso

__all__ = ["PERSONA_SESSION", "USER_SESSION", "Identity", "uuid4", "rand_id", "access_key", "persona_identity",
           "user_identity", "iam_user_identity"]

PERSONA_SESSION = timedelta(seconds=900)
USER_SESSION = timedelta(hours=12)
_KEY = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_ID = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

def uuid4(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))

def rand_id(rng: random.Random, prefix: str, n: int = 17) -> str:
    return prefix + "".join(rng.choice(_ID) for _ in range(n))

def access_key(rng: random.Random, prefix: str) -> str:
    return prefix + "".join(rng.choice(_KEY) for _ in range(16))

@dataclass(frozen=True)
class Identity:
    kind: str
    name: str
    principal_arn: str
    user_identity: dict
    start: datetime
    expires: datetime | None

    @property
    def arn(self) -> str:
        return self.user_identity.get("arn") or ""

    @property
    def key(self) -> str:
        return key_of_event({"userIdentity": self.user_identity})

    def valid_at(self, t: datetime) -> bool:
        return self.start <= t and (self.expires is None or t <= self.expires)

def _issuer(ui: dict) -> dict:
    issuer = ((ui.get("sessionContext") or {}).get("sessionIssuer") or {})
    if not issuer.get("arn") or not issuer.get("principalId"):
        raise ValueError("в образце userIdentity нет sessionIssuer с arn и principalId")
    return issuer

def _fresh(sample_ui: dict, start: datetime) -> dict:
    ui = copy.deepcopy(sample_ui)
    ui.pop("invokedBy", None)
    ui.pop("inScopeOf", None)
    ctx = ui.setdefault("sessionContext", {})
    ctx.setdefault("attributes", {})["creationDate"] = iso(start)
    ctx["attributes"].setdefault("mfaAuthenticated", "false")
    return ui

def persona_identity(sample_ui: dict, persona: str, start: datetime, rng: random.Random) -> Identity:
    issuer = _issuer(sample_ui)
    role = issuer.get("userName") or issuer["arn"].rsplit("/", 1)[-1]
    session = f"persona-{persona}-{start.strftime('%Y%m%dT%H%M%SZ')}-{rng.getrandbits(24):06x}"
    account = sample_ui.get("accountId") or issuer.get("accountId")
    ui = _fresh(sample_ui, start)
    ui.update({"type": "AssumedRole", "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}",
               "principalId": f"{issuer['principalId']}:{session}", "accessKeyId": access_key(rng, "ASIA")})
    return Identity("persona", persona, issuer["arn"], ui, start, start + PERSONA_SESSION)

def user_identity(sample_ui: dict, start: datetime, rng: random.Random) -> Identity:
    issuer = _issuer(sample_ui)
    ui = _fresh(sample_ui, start)
    ui["accessKeyId"] = access_key(rng, "ASIA")
    return Identity("user", "user", issuer["arn"], ui, start, start + USER_SESSION)

def iam_user_identity(account: str, user: str, user_id: str, key_id: str, created: datetime,
                      proxy_principal: str) -> Identity:
    ui = {"type": "IAMUser", "principalId": user_id, "arn": f"arn:aws:iam::{account}:user/{user}",
          "accountId": account, "accessKeyId": key_id, "userName": user}
    return Identity("iam-user", user, proxy_principal, ui, created, None)
