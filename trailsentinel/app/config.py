from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from .. import DATA_DIR, REPO
from ..store import db

__all__ = [
    "LOOPBACK_HOSTS",
    "DEFAULT_COOKIE_NAME",
    "DEFAULT_SESSION_TTL_HOURS",
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "LLM_PROFILES",
    "DEFAULT_LLM_PROFILE",
    "DEFAULT_CLOUD_BASE_URL",
    "DEFAULT_CLOUD_MODEL",
    "DEFAULT_LOCAL_BASE_URL",
    "DEFAULT_LOCAL_MODEL",
    "DEFAULT_LLM_TIMEOUT_S",
    "DEFAULT_LLM_MAX_TOKENS",
    "DEFAULT_LLM_TEMPERATURE",
    "LlmConfig",
    "AppConfig",
    "DOCKER_LOCAL_HOSTS",
    "is_loopback_host",
    "is_allowed_local_llm_host",
    "validate_loopback_host",
    "is_allowed_origin",
    "resolve_chat_completions_url",
    "safe_base_url",
]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DOCKER_LOCAL_HOSTS = frozenset({"host.docker.internal", "ollama"})
CONTAINER_BIND_HOSTS = frozenset({"0.0.0.0", "::"})
DEFAULT_COOKIE_NAME = "ts_session"
DEFAULT_SESSION_TTL_HOURS = 12
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_WORKER_NAME = "default"

LLM_PROFILES = ("cloud-redacted", "local-detailed")
DEFAULT_LLM_PROFILE = "cloud-redacted"
DEFAULT_CLOUD_BASE_URL = "https://api.deepseek.com"
DEFAULT_CLOUD_MODEL = "deepseek-chat"
DEFAULT_LOCAL_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_LOCAL_MODEL = "qwen3.5:9b"
DEFAULT_LLM_TIMEOUT_S = 180.0
DEFAULT_LLM_MAX_TOKENS = 2048
DEFAULT_LLM_TEMPERATURE = 0.2
LLM_REASONING_EFFORTS = ("none", "low", "medium", "high")

def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    return cleaned in LOOPBACK_HOSTS

def is_allowed_local_llm_host(host: str, *, allow_docker_host: bool = False) -> bool:
    cleaned = host.strip().lower().strip("[]")
    if cleaned in LOOPBACK_HOSTS:
        return True
    return allow_docker_host and cleaned in DOCKER_LOCAL_HOSTS

def validate_loopback_host(host: str, *, allow_container_bind: bool = False) -> str:
    cleaned = host.strip()
    if is_loopback_host(cleaned):
        return cleaned
    if allow_container_bind and cleaned.strip("[]") in CONTAINER_BIND_HOSTS:
        return cleaned
    raise ValueError(
        f"приложение TrailSentinel слушает только loopback ({', '.join(sorted(LOOPBACK_HOSTS))}); "
        f"получено: {host!r}"
    )

def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}

def _parse_int(
    value: str | None,
    default: int,
    *,
    minimum: int = 1,
    maximum: int | None = None,
) -> int:
    if value is None or not value.strip():
        return default
    parsed = int(value.strip())
    if parsed < minimum:
        raise ValueError(f"значение должно быть не меньше {minimum}: {parsed}")
    if maximum is not None and parsed > maximum:
        raise ValueError(f"значение должно быть не больше {maximum}: {parsed}")
    return parsed

def _parse_float(
    value: str | None,
    default: float,
    *,
    minimum: float = 0.0,
    maximum: float | None = None,
) -> float:
    if value is None or not value.strip():
        return default
    parsed = float(value.strip())
    if parsed < minimum:
        raise ValueError(f"значение должно быть не меньше {minimum}: {parsed}")
    if maximum is not None and parsed > maximum:
        raise ValueError(f"значение должно быть не больше {maximum}: {parsed}")
    return parsed

def is_allowed_origin(origin: str, extra_origins: tuple[str, ...] = ()) -> bool:
    raw = origin.strip()
    if not raw or raw == "null":
        return False
    if extra_origins and raw in extra_origins:
        return True
    try:
        parsed = urlparse(raw)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    return is_loopback_host(parsed.hostname)

def resolve_chat_completions_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    if not cleaned:
        raise ValueError("LLM_BASE_URL не задан")
    if cleaned.endswith("/chat/completions"):
        return cleaned
    if cleaned.endswith("/v1"):
        return f"{cleaned}/chat/completions"
    return f"{cleaned}/v1/chat/completions"

def safe_base_url(base_url: str) -> str | None:
    raw = base_url.strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    if not parsed.scheme or not parsed.hostname:
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    if parsed.port is not None:
        return f"{parsed.scheme}://{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}"

@dataclass(frozen=True)
class LlmConfig:

    enabled: bool = False
    profile: str = DEFAULT_LLM_PROFILE
    allow_external: bool = False
    base_url: str = DEFAULT_CLOUD_BASE_URL
    model: str = DEFAULT_CLOUD_MODEL
    api_key: str | None = field(default=None, repr=False)
    timeout_s: float = DEFAULT_LLM_TIMEOUT_S
    max_tokens: int = DEFAULT_LLM_MAX_TOKENS
    temperature: float = DEFAULT_LLM_TEMPERATURE
    reasoning_effort: str | None = None
    cloud_base_url: str | None = None
    cloud_model: str | None = None
    cloud_models: tuple[str, ...] = ()
    local_base_url: str | None = None
    local_model: str | None = None
    local_models: tuple[str, ...] = ()
    local_reasoning_effort: str | None = None
    local_allow_docker_host: bool = False

    @staticmethod
    def _parse_models_csv(raw: str | None, primary: str) -> tuple[str, ...]:
        out: list[str] = []
        if primary:
            out.append(primary)
        if raw:
            for part in raw.split(","):
                item = part.strip()
                if item and item not in out:
                    out.append(item)
        return tuple(out)

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        env_file: Path = db.ENV_FILE,
    ) -> "LlmConfig":
        env = os.environ if environ is None else environ
        from_file = db.read_env_file(env_file)

        def _get(key: str) -> str | None:
            return env.get(key) if key in env else from_file.get(key)

        enabled = _parse_bool(_get("LLM_ENABLED"), default=False)
        profile = (_get("LLM_PROFILE") or DEFAULT_LLM_PROFILE).strip().lower() or DEFAULT_LLM_PROFILE
        allow_external = _parse_bool(_get("LLM_ALLOW_EXTERNAL"), default=False)

        default_url = DEFAULT_LOCAL_BASE_URL if profile == "local-detailed" else DEFAULT_CLOUD_BASE_URL
        default_model = DEFAULT_LOCAL_MODEL if profile == "local-detailed" else DEFAULT_CLOUD_MODEL

        base_url = (_get("LLM_BASE_URL") or default_url).strip()
        model = (_get("LLM_MODEL") or default_model).strip()
        raw_key = _get("LLM_API_KEY")
        api_key = raw_key.strip() if raw_key and raw_key.strip() else None

        timeout_s = _parse_float(_get("LLM_TIMEOUT_SECONDS"), DEFAULT_LLM_TIMEOUT_S, minimum=1.0, maximum=300.0)
        max_tokens = _parse_int(_get("LLM_MAX_TOKENS"), DEFAULT_LLM_MAX_TOKENS, minimum=128, maximum=8192)
        temperature = _parse_float(_get("LLM_TEMPERATURE"), DEFAULT_LLM_TEMPERATURE, minimum=0.0, maximum=1.5)
        raw_effort = (_get("LLM_REASONING_EFFORT") or "").strip().lower()
        reasoning_effort = raw_effort if raw_effort in LLM_REASONING_EFFORTS else None

        cloud_base_url = (
            _get("LLM_CLOUD_BASE_URL")
            or (base_url if profile == "cloud-redacted" else DEFAULT_CLOUD_BASE_URL)
        ).strip()
        cloud_model = (
            _get("LLM_CLOUD_MODEL")
            or (model if profile == "cloud-redacted" else DEFAULT_CLOUD_MODEL)
        ).strip()
        cloud_models = cls._parse_models_csv(_get("LLM_CLOUD_MODELS"), cloud_model)

        local_base_url = (
            _get("LLM_LOCAL_BASE_URL")
            or (base_url if profile == "local-detailed" else DEFAULT_LOCAL_BASE_URL)
        ).strip()
        local_model = (
            _get("LLM_LOCAL_MODEL")
            or (model if profile == "local-detailed" else DEFAULT_LOCAL_MODEL)
        ).strip()
        local_models = cls._parse_models_csv(_get("LLM_LOCAL_MODELS"), local_model)
        raw_local_effort = (_get("LLM_LOCAL_REASONING_EFFORT") or "").strip().lower()
        if raw_local_effort in LLM_REASONING_EFFORTS:
            local_reasoning_effort: str | None = raw_local_effort
        elif profile == "local-detailed" and reasoning_effort is not None:
            local_reasoning_effort = reasoning_effort
        else:
            local_reasoning_effort = "none"
        local_allow_docker_host = _parse_bool(_get("LLM_LOCAL_ALLOW_DOCKER_HOST"), default=False)

        return cls(
            enabled=enabled,
            profile=profile,
            allow_external=allow_external,
            base_url=base_url,
            model=model,
            api_key=api_key,
            timeout_s=timeout_s,
            max_tokens=max_tokens,
            temperature=temperature,
            reasoning_effort=reasoning_effort,
            cloud_base_url=cloud_base_url,
            cloud_model=cloud_model,
            cloud_models=cloud_models,
            local_base_url=local_base_url,
            local_model=local_model,
            local_models=local_models,
            local_reasoning_effort=local_reasoning_effort,
            local_allow_docker_host=local_allow_docker_host,
        )

    def for_profile(self, profile: str | None = None, *, model: str | None = None) -> "LlmConfig":
        target_profile = (profile or self.profile).strip().lower()
        selected_model = model.strip() if isinstance(model, str) and model.strip() else None

        if target_profile == self.profile and selected_model is None:
            return self

        if target_profile == "cloud-redacted":
            eff_url = self.cloud_base_url or (
                self.base_url if self.profile == "cloud-redacted" else DEFAULT_CLOUD_BASE_URL
            )
            eff_model = selected_model or self.cloud_model or (
                self.model if self.profile == "cloud-redacted" else DEFAULT_CLOUD_MODEL
            )
            eff_effort = self.reasoning_effort if self.profile == "cloud-redacted" else None
        elif target_profile == "local-detailed":
            eff_url = self.local_base_url or (
                self.base_url if self.profile == "local-detailed" else DEFAULT_LOCAL_BASE_URL
            )
            eff_model = selected_model or self.local_model or (
                self.model if self.profile == "local-detailed" else DEFAULT_LOCAL_MODEL
            )
            eff_effort = (
                self.local_reasoning_effort
                if self.local_reasoning_effort is not None
                else (self.reasoning_effort if self.profile == "local-detailed" else "none")
            )
        else:
            return LlmConfig(
                enabled=self.enabled,
                profile=target_profile,
                allow_external=self.allow_external,
                base_url=self.base_url,
                model=selected_model or self.model,
                api_key=self.api_key,
                timeout_s=self.timeout_s,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                reasoning_effort=self.reasoning_effort,
            )

        return LlmConfig(
            enabled=self.enabled,
            profile=target_profile,
            allow_external=self.allow_external,
            base_url=eff_url,
            model=eff_model,
            api_key=self.api_key if target_profile == "cloud-redacted" else None,
            timeout_s=self.timeout_s,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            reasoning_effort=eff_effort,
            cloud_base_url=self.cloud_base_url,
            cloud_model=self.cloud_model,
            cloud_models=self.cloud_models,
            local_base_url=self.local_base_url,
            local_model=self.local_model,
            local_models=self.local_models,
            local_reasoning_effort=self.local_reasoning_effort,
            local_allow_docker_host=self.local_allow_docker_host,
        )

    def check_ready(self) -> tuple[bool, str | None]:
        if not self.enabled:
            return False, "LLM-слой отключён (LLM_ENABLED=false)"
        if self.profile not in LLM_PROFILES:
            return (
                False,
                f"недопустимый профиль LLM {self.profile!r}; разрешены: {', '.join(LLM_PROFILES)}",
            )
        if not self.model.strip():
            return False, "не задана модель LLM (LLM_MODEL)"
        raw_url = self.base_url.strip()
        if not raw_url:
            return False, "не задан адрес LLM (LLM_BASE_URL)"
        try:
            parsed = urlparse(raw_url)
        except ValueError:
            return False, "некорректный URL в LLM_BASE_URL"
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False, "LLM_BASE_URL должен быть корректным http(s)-адресом"
        if parsed.username is not None or parsed.password is not None:
            return False, "LLM_BASE_URL не должен содержать учётные данные в адресе"

        if self.profile == "local-detailed":
            if not is_allowed_local_llm_host(parsed.hostname, allow_docker_host=self.local_allow_docker_host):
                return (
                    False,
                    "профиль local-detailed разрешён строго для loopback (127.0.0.1 / localhost / ::1)",
                )
            return True, None

        if not self.allow_external:
            return (
                False,
                "для профиля cloud-redacted требуется явное разрешение внешнего API (LLM_ALLOW_EXTERNAL=true)",
            )
        if not self.api_key:
            return False, "для профиля cloud-redacted не задан LLM_API_KEY в .env"
        if parsed.scheme != "https" and not is_loopback_host(parsed.hostname):
            return False, "внешний LLM_BASE_URL должен использовать HTTPS"
        return True, None

    def to_public_dict(self, *, discovered_local_models: list[str] | None = None) -> dict[str, Any]:
        ready, reason = self.check_ready()

        cloud_cfg = self.for_profile("cloud-redacted")
        cloud_ready, cloud_reason = cloud_cfg.check_ready()
        cloud_models = list(self.cloud_models) if self.cloud_models else ([cloud_cfg.model] if cloud_cfg.model else [])
        if cloud_cfg.model and cloud_cfg.model not in cloud_models:
            cloud_models.insert(0, cloud_cfg.model)

        local_cfg = self.for_profile("local-detailed")
        local_ready, local_reason = local_cfg.check_ready()
        local_models: list[str] = []
        for m in [
            *(discovered_local_models or []),
            *(self.local_models or ()),
            *([local_cfg.model] if local_cfg.model else []),
        ]:
            if m and m not in local_models:
                local_models.append(m)

        profiles = [
            {
                "profile": "cloud-redacted",
                "label": "Облако · обезличено",
                "ready": cloud_ready,
                "reason": cloud_reason,
                "default_model": cloud_cfg.model or None,
                "models": cloud_models,
                "base_url_host": safe_base_url(cloud_cfg.base_url),
                "is_external": True,
            },
            {
                "profile": "local-detailed",
                "label": "Локально · loopback",
                "ready": local_ready,
                "reason": local_reason,
                "default_model": local_cfg.model or None,
                "models": local_models,
                "base_url_host": safe_base_url(local_cfg.base_url),
                "is_external": False,
            },
        ]
        any_ready = ready or any(p["ready"] for p in profiles)

        return {
            "enabled": self.enabled,
            "ready": ready,
            "any_ready": any_ready,
            "reason": reason,
            "profile": self.profile,
            "model": self.model or None,
            "base_url_host": safe_base_url(self.base_url),
            "is_external": self.profile == "cloud-redacted",
            "allow_external": self.allow_external,
            "has_api_key": bool(self.api_key),
            "timeout_s": self.timeout_s,
            "profiles": profiles,
        }

@dataclass(frozen=True)
class AppConfig:
    data_dir: Path = DATA_DIR
    web_dist_dir: Path = field(default_factory=lambda: REPO / "web" / "dist")
    worker_name: str = DEFAULT_WORKER_NAME
    cookie_name: str = DEFAULT_COOKIE_NAME
    cookie_secure: bool = False
    session_ttl: timedelta = field(default_factory=lambda: timedelta(hours=DEFAULT_SESSION_TTL_HOURS))
    allowed_origins: tuple[str, ...] = ()
    llm: LlmConfig = field(default_factory=LlmConfig)

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        env_file: Path = db.ENV_FILE,
        *,
        data_dir: Path | None = None,
        web_dist_dir: Path | None = None,
        worker_name: str | None = None,
        llm: LlmConfig | None = None,
    ) -> "AppConfig":
        env = os.environ if environ is None else environ
        from_file = db.read_env_file(env_file)

        def _get(key: str) -> str | None:
            return env.get(key) if key in env else from_file.get(key)

        ttl_hours = _parse_int(_get("TRAILSENTINEL_SESSION_TTL_HOURS"), DEFAULT_SESSION_TTL_HOURS, minimum=1)
        cookie_secure = _parse_bool(_get("TRAILSENTINEL_COOKIE_SECURE"), default=False)
        cookie_name = (_get("TRAILSENTINEL_COOKIE_NAME") or DEFAULT_COOKIE_NAME).strip() or DEFAULT_COOKIE_NAME
        raw_origins = (_get("TRAILSENTINEL_ALLOWED_ORIGINS") or "").strip()
        extra_origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())

        return cls(
            data_dir=data_dir or DATA_DIR,
            web_dist_dir=web_dist_dir or (REPO / "web" / "dist"),
            worker_name=(worker_name or _get("TRAILSENTINEL_WORKER_NAME") or DEFAULT_WORKER_NAME).strip(),
            cookie_name=cookie_name,
            cookie_secure=cookie_secure,
            session_ttl=timedelta(hours=ttl_hours),
            allowed_origins=extra_origins,
            llm=llm if llm is not None else LlmConfig.from_env(env, env_file),
        )
