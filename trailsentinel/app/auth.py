from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import and_, insert, select, update
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from ..features import slices
from ..store import schema
from .config import AppConfig, is_allowed_origin

__all__ = [
    "MIN_PASSWORD_LEN",
    "USERNAME_RE",
    "AuthError",
    "UserExistsError",
    "UserNotFoundError",
    "AuthUser",
    "SessionInfo",
    "hash_password",
    "verify_password",
    "hash_token",
    "generate_token",
    "validate_username",
    "validate_password",
    "create_user",
    "set_user_active",
    "authenticate_credentials",
    "create_session",
    "authenticate_token",
    "revoke_session_by_token",
    "revoke_user_sessions",
    "check_csrf_headers",
]

MIN_PASSWORD_LEN = 8
USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")

_HASHER = PasswordHasher()
_DUMMY_HASH = _HASHER.hash(secrets.token_urlsafe(24))

class AuthError(ValueError):
    pass

class UserExistsError(AuthError):
    pass

class UserNotFoundError(AuthError):
    pass

@dataclass(frozen=True)
class AuthUser:
    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": slices.iso(self.created_at),
        }

@dataclass(frozen=True)
class SessionInfo:
    session_id: int
    user: AuthUser
    created_at: datetime
    expires_at: datetime

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "user": self.user.to_public_dict(),
            "session": {
                "created_at": slices.iso(self.created_at),
                "expires_at": slices.iso(self.expires_at),
            },
        }

def utcnow() -> datetime:
    return datetime.now(timezone.utc)

def validate_username(username: str) -> str:
    cleaned = username.strip()
    if not USERNAME_RE.fullmatch(cleaned):
        raise AuthError(
            "имя пользователя должно содержать 2–64 символа [a-zA-Z0-9._-] и начинаться с буквы или цифры"
        )
    return cleaned

def validate_password(password: str, *, min_len: int = MIN_PASSWORD_LEN) -> str:
    if not isinstance(password, str) or len(password) < min_len:
        raise AuthError(f"пароль должен быть длиной не менее {min_len} символов")
    if password.strip() == "":
        raise AuthError("пароль не может состоять только из пробелов")
    return password

def hash_password(password: str) -> str:
    return _HASHER.hash(password)

def verify_password(password_hash: str, password: str) -> bool:
    try:
        return bool(_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False

def generate_token() -> str:
    return secrets.token_urlsafe(32)

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def create_user(
    conn: Connection,
    *,
    username: str,
    password: str,
    role: str = "analyst",
    now: datetime | None = None,
) -> AuthUser:
    uname = validate_username(username)
    pwd = validate_password(password)
    if role not in schema.APP_ROLES:
        raise AuthError(f"недопустимая роль {role!r}; разрешены: {', '.join(schema.APP_ROLES)}")

    ts = now or utcnow()
    pwd_hash = hash_password(pwd)
    u = schema.app_users
    try:
        row = conn.execute(
            insert(u)
            .values(
                username=uname,
                password_hash=pwd_hash,
                role=role,
                is_active=True,
                created_at=ts,
            )
            .returning(u.c.id, u.c.username, u.c.role, u.c.is_active, u.c.created_at)
        ).mappings().one()
    except IntegrityError as exc:
        raise UserExistsError(f"пользователь {uname!r} уже существует") from exc

    return AuthUser(
        id=int(row["id"]),
        username=row["username"],
        role=row["role"],
        is_active=bool(row["is_active"]),
        created_at=row["created_at"],
    )

def revoke_user_sessions(conn: Connection, user_id: int, *, now: datetime | None = None) -> int:
    ts = now or utcnow()
    s = schema.auth_sessions
    res = conn.execute(
        update(s)
        .where(s.c.user_id == user_id, s.c.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    return int(res.rowcount or 0)

def set_user_active(
    conn: Connection,
    username: str,
    *,
    is_active: bool,
    now: datetime | None = None,
) -> tuple[AuthUser, int]:
    ts = now or utcnow()
    u = schema.app_users
    row = conn.execute(
        update(u)
        .where(u.c.username == username.strip())
        .values(is_active=is_active, disabled_at=(None if is_active else ts))
        .returning(u.c.id, u.c.username, u.c.role, u.c.is_active, u.c.created_at)
    ).mappings().first()
    if row is None:
        raise UserNotFoundError(f"пользователь {username!r} не найден")
    revoked = 0 if is_active else revoke_user_sessions(conn, int(row["id"]), now=ts)
    return (
        AuthUser(
            id=int(row["id"]),
            username=row["username"],
            role=row["role"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        ),
        revoked,
    )

def authenticate_credentials(conn: Connection, username: str, password: str) -> AuthUser | None:
    if not username or not password:
        verify_password(_DUMMY_HASH, password or "")
        return None
    u = schema.app_users
    row = conn.execute(
        select(u.c.id, u.c.username, u.c.password_hash, u.c.role, u.c.is_active, u.c.created_at)
        .where(u.c.username == username.strip())
    ).mappings().first()

    if row is None:
        verify_password(_DUMMY_HASH, password)
        return None

    ok = verify_password(row["password_hash"], password)
    if not ok or not row["is_active"]:
        return None

    return AuthUser(
        id=int(row["id"]),
        username=row["username"],
        role=row["role"],
        is_active=bool(row["is_active"]),
        created_at=row["created_at"],
    )

def create_session(
    conn: Connection,
    user: AuthUser,
    *,
    ttl: timedelta,
    now: datetime | None = None,
) -> tuple[str, SessionInfo]:
    ts = now or utcnow()
    expires = ts + ttl
    raw_token = generate_token()
    s = schema.auth_sessions
    row = conn.execute(
        insert(s)
        .values(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            created_at=ts,
            expires_at=expires,
            last_seen_at=ts,
        )
        .returning(s.c.id, s.c.created_at, s.c.expires_at)
    ).mappings().one()
    return raw_token, SessionInfo(
        session_id=int(row["id"]),
        user=user,
        created_at=row["created_at"],
        expires_at=row["expires_at"],
    )

def authenticate_token(
    conn: Connection,
    raw_token: str | None,
    *,
    now: datetime | None = None,
) -> SessionInfo | None:
    if not raw_token or len(raw_token) < 16 or len(raw_token) > 256:
        return None
    ts = now or utcnow()
    s = schema.auth_sessions
    u = schema.app_users
    row = conn.execute(
        select(
            s.c.id.label("session_id"),
            s.c.created_at.label("session_created_at"),
            s.c.expires_at.label("session_expires_at"),
            u.c.id.label("user_id"),
            u.c.username,
            u.c.role,
            u.c.is_active,
            u.c.created_at.label("user_created_at"),
        )
        .select_from(s.join(u, s.c.user_id == u.c.id))
        .where(
            and_(
                s.c.token_hash == hash_token(raw_token),
                s.c.revoked_at.is_(None),
                s.c.expires_at > ts,
                u.c.is_active.is_(True),
            )
        )
    ).mappings().first()
    if row is None:
        return None
    return SessionInfo(
        session_id=int(row["session_id"]),
        user=AuthUser(
            id=int(row["user_id"]),
            username=row["username"],
            role=row["role"],
            is_active=bool(row["is_active"]),
            created_at=row["user_created_at"],
        ),
        created_at=row["session_created_at"],
        expires_at=row["session_expires_at"],
    )

def revoke_session_by_token(conn: Connection, raw_token: str | None, *, now: datetime | None = None) -> bool:
    if not raw_token:
        return False
    ts = now or utcnow()
    s = schema.auth_sessions
    res = conn.execute(
        update(s)
        .where(s.c.token_hash == hash_token(raw_token), s.c.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    return bool(res.rowcount)

def check_csrf_headers(headers: Any, config: AppConfig) -> str | None:
    xrw = (headers.get("x-requested-with") or "").strip()
    if not xrw:
        return "требуется заголовок X-Requested-With для изменяющего запроса"

    origin = (headers.get("origin") or "").strip()
    if origin and not is_allowed_origin(origin, config.allowed_origins):
        return "недопустимый заголовок Origin"

    if not origin:
        referer = (headers.get("referer") or "").strip()
        if referer and not is_allowed_origin(referer, config.allowed_origins):
            return "недопустимый заголовок Referer"

    return None
