from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from sqlalchemy import create_engine
from sqlalchemy.engine import URL, Engine

from .. import REPO

ENV_FILE = REPO / ".env"
DRIVER = "postgresql+psycopg"
KEYS = ("POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD")
DEFAULTS = {
    "POSTGRES_HOST": "127.0.0.1",
    "POSTGRES_PORT": "5432",
    "POSTGRES_DB": "trailsentinel",
    "POSTGRES_USER": "trailsentinel",
}

def read_env_file(path: Path = ENV_FILE) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key.strip()] = value
    return out

def settings(environ: Mapping[str, str] | None = None, env_file: Path = ENV_FILE) -> dict[str, str]:
    env = os.environ if environ is None else environ
    from_file = read_env_file(env_file)
    out = {}
    for key in KEYS:
        value = env.get(key) or from_file.get(key) or DEFAULTS.get(key)
        if value:
            out[key] = value
    if "POSTGRES_PASSWORD" not in out:
        raise RuntimeError("нет POSTGRES_PASSWORD: задайте переменную или создайте .env по .env.example")
    return out

def database_url(database: str | None = None, environ: Mapping[str, str] | None = None,
                 env_file: Path = ENV_FILE) -> URL:
    s = settings(environ, env_file)
    return URL.create(DRIVER, username=s["POSTGRES_USER"], password=s["POSTGRES_PASSWORD"],
                      host=s["POSTGRES_HOST"], port=int(s["POSTGRES_PORT"]),
                      database=database or s["POSTGRES_DB"])

def safe_url(url: URL) -> str:
    return url.render_as_string(hide_password=True)

def make_engine(url: URL | None = None, connect_timeout: int = 10, **kwargs: Any) -> Engine:
    connect_args = {"connect_timeout": connect_timeout, **kwargs.pop("connect_args", {})}
    return create_engine(url or database_url(), connect_args=connect_args, **kwargs)
