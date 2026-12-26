from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Callable

from sqlalchemy.exc import OperationalError

from ..store import db
from . import auth
from .config import AppConfig, DEFAULT_HOST, DEFAULT_PORT, validate_loopback_host

__all__ = ["cmd_create_user", "cmd_set_active", "cmd_serve", "main"]

def _read_password_interactive(prompt_fn: Callable[[str], str] = getpass.getpass) -> str:
    pwd = prompt_fn("Пароль: ")
    confirm = prompt_fn("Повторите пароль: ")
    if pwd != confirm:
        raise auth.AuthError("пароли не совпадают")
    return pwd

def cmd_create_user(
    args: argparse.Namespace,
    *,
    engine=None,
    prompt_fn: Callable[[str], str] = getpass.getpass,
    stdin=None,
) -> int:
    try:
        if args.password_stdin:
            stream = sys.stdin if stdin is None else stdin
            raw = stream.readline()
            password = raw.rstrip("\r\n")
        else:
            password = _read_password_interactive(prompt_fn)
        auth.validate_username(args.username)
        auth.validate_password(password)
    except (auth.AuthError, EOFError, KeyboardInterrupt) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2

    own_engine = engine is None
    if own_engine:
        try:
            engine = db.make_engine()
        except RuntimeError as exc:
            print(f"Ошибка БД: {exc}", file=sys.stderr)
            return 1

    try:
        with engine.begin() as conn:
            user = auth.create_user(conn, username=args.username, password=password, role=args.role)
        print(json.dumps({"status": "created", "user": user.to_public_dict()}, ensure_ascii=False))
        return 0
    except auth.AuthError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    except OperationalError as exc:
        print(f"Локальный PostgreSQL недоступен: {exc}", file=sys.stderr)
        return 1
    finally:
        if own_engine and engine is not None:
            engine.dispose()

def cmd_set_active(args: argparse.Namespace, *, is_active: bool, engine=None) -> int:
    own_engine = engine is None
    if own_engine:
        try:
            engine = db.make_engine()
        except RuntimeError as exc:
            print(f"Ошибка БД: {exc}", file=sys.stderr)
            return 1
    try:
        with engine.begin() as conn:
            user, revoked = auth.set_user_active(conn, args.username, is_active=is_active)
        print(
            json.dumps(
                {
                    "status": "enabled" if is_active else "disabled",
                    "user": user.to_public_dict(),
                    "revoked_sessions": revoked,
                },
                ensure_ascii=False,
            )
        )
        return 0
    except auth.AuthError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    except OperationalError as exc:
        print(f"Локальный PostgreSQL недоступен: {exc}", file=sys.stderr)
        return 1
    finally:
        if own_engine and engine is not None:
            engine.dispose()

def cmd_serve(args: argparse.Namespace) -> int:
    allow_container_bind = os.environ.get("TRAILSENTINEL_CONTAINER_BIND", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    try:
        host = validate_loopback_host(args.host or DEFAULT_HOST, allow_container_bind=allow_container_bind)
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    port = int(args.port or DEFAULT_PORT)
    if not (1 <= port <= 65535):
        print(f"Ошибка: порт вне диапазона 1..65535: {port}", file=sys.stderr)
        return 2

    import uvicorn
    from .main import create_app

    cfg = AppConfig.from_env(
        data_dir=Path(args.data_dir) if getattr(args, "data_dir", None) else None,
        worker_name=getattr(args, "worker_name", None),
    )
    app = create_app(config=cfg)
    uvicorn.run(app, host=host, port=port, log_level=getattr(args, "log_level", "info"))
    return 0

def main(args: argparse.Namespace) -> int:
    if args.action == "create-user":
        return cmd_create_user(args)
    if args.action == "disable-user":
        return cmd_set_active(args, is_active=False)
    if args.action == "enable-user":
        return cmd_set_active(args, is_active=True)
    if args.action == "serve":
        return cmd_serve(args)
    return 2
