from __future__ import annotations

import re

__all__ = ["ERROR_CLASSES", "PREFIXES", "RULES", "normalize", "error_class"]

ERROR_CLASSES = ("denied", "not_found", "invalid", "server", "throttled", "dryrun", "other")
PREFIXES = ("Client.", "Server.")
RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("dryrun", re.compile(r"^DryRunOperation")),
    ("denied", re.compile(r"^(?:AccessDenied|Unauthorized)")),
    ("throttled", re.compile(r"^Throttling")),
    ("not_found", re.compile(r"^NoSuch|NotFound")),
    ("invalid", re.compile(r"^(?:Validation|Invalid)")),
    ("server", re.compile(r"^(?:Internal|ServiceUnavailable)")),
)

def normalize(code: str) -> str:
    for prefix in PREFIXES:
        if code.startswith(prefix):
            return code[len(prefix):]
    return code

def error_class(code: object) -> str | None:
    if code is None or code == "":
        return None
    name = normalize(str(code))
    for cls, pattern in RULES:
        if pattern.search(name):
            return cls
    return "other"
