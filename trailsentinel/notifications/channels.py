from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable, Mapping

import httpx

from ..store import db
from .ssrf import SsrfBlockedError, validate_webhook_url

__all__ = [
    "ALLOWED_ENV_PREFIXES",
    "DEFAULT_TIMEOUT_S",
    "NotificationError",
    "ChannelValidationError",
    "DeliveryOutcome",
    "IncidentNotificationEvent",
    "mask_secret_hint",
    "validate_secret_ref",
    "resolve_channel_secret",
    "sanitize_error_message",
    "validate_channel_config",
    "format_incident_text",
    "build_webhook_payload",
    "send_telegram",
    "send_email",
    "send_webhook",
]

DEFAULT_TIMEOUT_S = 10.0
ALLOWED_ENV_PREFIXES = (
    "ALERT_",
    "NOTIFY_",
    "TELEGRAM_",
    "SMTP_",
    "WEBHOOK_",
    "TRAILSENTINEL_NOTIFY_",
)
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TELEGRAM_CHAT_RE = re.compile(r"^-?\d{4,20}$|^@[A-Za-z0-9_]{5,32}$")
_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@")
_TG_TOKEN_URL_RE = re.compile(r"/bot[^/\s]+/")

class NotificationError(RuntimeError):
    pass

class ChannelValidationError(ValueError):
    pass

@dataclass(frozen=True)
class DeliveryOutcome:
    status: str
    http_status: int | None = None
    error_message: str | None = None

@dataclass(frozen=True)
class IncidentNotificationEvent:
    event_type: str
    incident_id: int | None
    session_id: str | None
    dataset: str
    priority: str
    previous_priority: str | None
    status: str
    actor_key: str
    actor_label: str
    priority_reason: str | None
    signature_summary: str | None
    session_started_at: str | None
    lstm_mean: float | None = None
    markov_mean: float | None = None

def mask_secret_hint(secret: str | None) -> str | None:
    if not secret:
        return None
    cleaned = secret.strip()
    if not cleaned:
        return None
    if len(cleaned) >= 8:
        return f"••••{cleaned[-4:]}"
    return "••••"

def validate_secret_ref(secret_ref: str | None) -> str | None:
    if secret_ref is None:
        return None
    cleaned = secret_ref.strip()
    if not cleaned:
        return None
    if not cleaned.startswith("env:"):
        raise ChannelValidationError("secret_ref должен начинаться с префикса 'env:' (например, env:ALERT_TG_TOKEN)")
    var_name = cleaned[4:].strip()
    if not _ENV_NAME_RE.fullmatch(var_name):
        raise ChannelValidationError("некорректное имя переменной окружения в secret_ref")
    if not any(var_name.startswith(pref) for pref in ALLOWED_ENV_PREFIXES):
        allowed = ", ".join(ALLOWED_ENV_PREFIXES)
        raise ChannelValidationError(
            f"в secret_ref разрешены только переменные с префиксами: {allowed}"
        )
    return f"env:{var_name}"

def resolve_channel_secret(
    *,
    secret_ref: str | None,
    secret_value: str | None,
    environ: Mapping[str, str] | None = None,
    env_file: Path = db.ENV_FILE,
) -> str | None:
    if secret_ref:
        validated = validate_secret_ref(secret_ref)
        assert validated is not None
        var_name = validated[4:]
        env = os.environ if environ is None else environ
        val = env.get(var_name)
        if not val:
            val = db.read_env_file(env_file).get(var_name)
        return val.strip() if val and val.strip() else None
    if secret_value and secret_value.strip():
        return secret_value.strip()
    return None

def sanitize_error_message(raw: str | None, *secrets: str | None, max_len: int = 240) -> str | None:
    if not raw:
        return None
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw)).strip()
    text = _TG_TOKEN_URL_RE.sub("/bot<redacted>/", text)
    text = _URL_CRED_RE.sub(r"\1<redacted>@", text)
    for sec in secrets:
        if sec and len(sec) >= 4:
            text = text.replace(sec, "<redacted>")
    text = re.sub(r"\s{2,}", " ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text or None

def validate_channel_config(
    channel_type: str,
    config: Mapping[str, Any],
    *,
    allow_private_webhooks: bool = False,
    resolver=None,
) -> dict[str, Any]:
    if not isinstance(config, Mapping):
        raise ChannelValidationError("config должен быть JSON-объектом")

    if channel_type == "telegram":
        chat_id = str(config.get("chat_id") or "").strip()
        if not chat_id or not _TELEGRAM_CHAT_RE.fullmatch(chat_id):
            raise ChannelValidationError("для Telegram требуется корректный chat_id (числовой ID или @channel)")
        api_base = str(config.get("api_base_url") or "https://api.telegram.org").strip().rstrip("/")
        if not api_base.startswith("https://") and not (allow_private_webhooks and api_base.startswith("http://")):
            raise ChannelValidationError("api_base_url Telegram должен использовать HTTPS")
        return {
            "chat_id": chat_id,
            "api_base_url": api_base,
            "disable_web_page_preview": bool(config.get("disable_web_page_preview", True)),
        }

    if channel_type == "email":
        smtp_host = str(config.get("smtp_host") or "").strip()
        if not smtp_host or len(smtp_host) > 255 or any(ch.isspace() for ch in smtp_host):
            raise ChannelValidationError("для Email требуется корректный smtp_host")
        try:
            smtp_port = int(config.get("smtp_port") or 587)
        except (TypeError, ValueError) as exc:
            raise ChannelValidationError("smtp_port должен быть целым числом") from exc
        if not (1 <= smtp_port <= 65535):
            raise ChannelValidationError("smtp_port вне диапазона 1..65535")
        use_ssl = bool(config.get("use_ssl", smtp_port == 465))
        use_tls = bool(config.get("use_tls", not use_ssl))
        smtp_user = str(config.get("smtp_user") or "").strip() or None
        from_addr = str(config.get("from_addr") or smtp_user or "").strip()
        if not from_addr or not _EMAIL_RE.fullmatch(from_addr):
            raise ChannelValidationError("для Email требуется корректный адрес отправителя from_addr")
        raw_to = config.get("to_addrs")
        if isinstance(raw_to, str):
            to_list = [part.strip() for part in raw_to.split(",") if part.strip()]
        elif isinstance(raw_to, list):
            to_list = [str(item).strip() for item in raw_to if str(item).strip()]
        else:
            to_list = []
        if not to_list or len(to_list) > 20 or any(not _EMAIL_RE.fullmatch(a) for a in to_list):
            raise ChannelValidationError("для Email требуется от 1 до 20 корректных адресов to_addrs")
        return {
            "smtp_host": smtp_host,
            "smtp_port": smtp_port,
            "use_ssl": use_ssl,
            "use_tls": use_tls,
            "smtp_user": smtp_user,
            "from_addr": from_addr,
            "to_addrs": to_list,
        }

    if channel_type == "webhook":
        url = str(config.get("url") or "").strip()
        kwargs: dict[str, Any] = {"allow_private": allow_private_webhooks}
        if resolver is not None:
            kwargs["resolver"] = resolver
        try:
            clean_url = validate_webhook_url(url, **kwargs)
        except SsrfBlockedError as exc:
            raise ChannelValidationError(str(exc)) from exc
        return {
            "url": clean_url,
            "redacted": bool(config.get("redacted", True)),
        }

    raise ChannelValidationError(f"неизвестный тип канала: {channel_type!r}")

def format_incident_text(ev: IncidentNotificationEvent) -> tuple[str, str]:
    prio_ru = {"high": "ВЫСОКИЙ", "medium": "СРЕДНИЙ", "low": "НИЗКИЙ"}.get(ev.priority, ev.priority.upper())
    if ev.event_type == "test":
        subject = "[TrailSentinel] Тестовое оповещение"
        body = (
            "TrailSentinel: тестовое оповещение.\n"
            "Канал связи настроен и доступен.\n"
            f"Набор: {ev.dataset} | Приоритет теста: {prio_ru}"
        )
        return subject, body

    prefix = "Эскалация инцидента" if ev.event_type == "incident_escalated" else "Новый инцидент"
    inc_tag = f"#{ev.incident_id}" if ev.incident_id is not None else ""
    subject = f"[TrailSentinel] {prio_ru}: {prefix} {inc_tag} ({ev.actor_label})".strip()
    lines = [
        f"TrailSentinel · {prefix} {inc_tag}".strip(),
        f"Приоритет: {prio_ru}" + (f" (было: {ev.previous_priority})" if ev.previous_priority else ""),
        f"Субъект: {ev.actor_label}",
    ]
    if ev.session_started_at:
        lines.append(f"Начало сессии (UTC): {ev.session_started_at}")
    if ev.priority_reason:
        lines.append(f"Основание: {ev.priority_reason}")
    if ev.signature_summary:
        lines.append(f"Сигнатура: {ev.signature_summary[:180]}")
    scores = []
    if ev.lstm_mean is not None:
        scores.append(f"LSTM={ev.lstm_mean:.4f}")
    if ev.markov_mean is not None:
        scores.append(f"Марков={ev.markov_mean:.4f}")
    if scores:
        lines.append("Оценки: " + ", ".join(scores))
    if ev.incident_id is not None:
        lines.append(f"Открыть локально: http://127.0.0.1:8000/incidents?selected={ev.incident_id}")
    return subject, "\n".join(lines)

def build_webhook_payload(ev: IncidentNotificationEvent, *, redacted: bool = True) -> dict[str, Any]:
    actor_display = ev.actor_label if not redacted else f"actor_{hashlib.sha256(ev.actor_key.encode()).hexdigest()[:8]}"
    payload: dict[str, Any] = {
        "source": "trailsentinel",
        "event_type": ev.event_type,
        "incident_id": ev.incident_id,
        "dataset": ev.dataset,
        "priority": ev.priority,
        "previous_priority": ev.previous_priority,
        "status": ev.status,
        "actor": actor_display,
        "priority_reason": ev.priority_reason,
        "session_started_at": ev.session_started_at,
        "lstm_mean": round(ev.lstm_mean, 4) if ev.lstm_mean is not None else None,
        "markov_mean": round(ev.markov_mean, 4) if ev.markov_mean is not None else None,
        "redacted": redacted,
    }
    if not redacted:
        payload["session_id"] = ev.session_id
        payload["actor_key"] = ev.actor_key
        payload["signature_summary"] = ev.signature_summary
    return payload

def send_telegram(
    config: Mapping[str, Any],
    secret: str | None,
    ev: IncidentNotificationEvent,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    transport: httpx.BaseTransport | None = None,
) -> DeliveryOutcome:
    if not secret:
        return DeliveryOutcome("failed", error_message="не задан токен Telegram-бота (secret_ref или secret_value)")
    chat_id = str(config.get("chat_id") or "").strip()
    api_base = str(config.get("api_base_url") or "https://api.telegram.org").rstrip("/")
    _, text = format_incident_text(ev)
    url = f"{api_base}/bot{secret}/sendMessage"
    body = {
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": bool(config.get("disable_web_page_preview", True)),
    }
    kwargs: dict[str, Any] = {"timeout": httpx.Timeout(timeout_s), "follow_redirects": False}
    if transport is not None:
        kwargs["transport"] = transport
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.post(url, json=body)
    except httpx.HTTPError as exc:
        return DeliveryOutcome("failed", error_message=sanitize_error_message(f"Telegram HTTP error: {exc.__class__.__name__}", secret))
    if resp.status_code in (301, 302, 303, 307, 308):
        return DeliveryOutcome("failed", http_status=resp.status_code, error_message="редирект запрещён политикой безопасности")
    if 200 <= resp.status_code < 300:
        return DeliveryOutcome("sent", http_status=resp.status_code)
    return DeliveryOutcome(
        "failed",
        http_status=resp.status_code,
        error_message=sanitize_error_message(f"Telegram HTTP {resp.status_code}: {resp.text[:160]}", secret),
    )

def send_email(
    config: Mapping[str, Any],
    secret: str | None,
    ev: IncidentNotificationEvent,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    smtp_factory: Callable[..., Any] | None = None,
) -> DeliveryOutcome:
    host = str(config.get("smtp_host") or "").strip()
    port = int(config.get("smtp_port") or 587)
    use_ssl = bool(config.get("use_ssl", False))
    use_tls = bool(config.get("use_tls", True))
    user = config.get("smtp_user")
    from_addr = str(config.get("from_addr") or "").strip()
    to_addrs = list(config.get("to_addrs") or [])

    subject, body = format_incident_text(ev)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(to_addrs)
    msg.set_content(body)

    factory = smtp_factory or (smtplib.SMTP_SSL if use_ssl else smtplib.SMTP)
    try:
        with factory(host, port, timeout=timeout_s) as client:
            if not use_ssl and use_tls:
                client.starttls()
            if user and secret:
                client.login(str(user), secret)
            client.send_message(msg)
        return DeliveryOutcome("sent")
    except Exception as exc:
        return DeliveryOutcome(
            "failed",
            error_message=sanitize_error_message(f"SMTP error ({exc.__class__.__name__}): {exc}", secret),
        )

def send_webhook(
    config: Mapping[str, Any],
    secret: str | None,
    ev: IncidentNotificationEvent,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    allow_private: bool = False,
    resolver=None,
    transport: httpx.BaseTransport | None = None,
) -> DeliveryOutcome:
    url = str(config.get("url") or "").strip()
    val_kwargs: dict[str, Any] = {"allow_private": allow_private}
    if resolver is not None:
        val_kwargs["resolver"] = resolver
    try:
        clean_url = validate_webhook_url(url, **val_kwargs)
    except SsrfBlockedError as exc:
        return DeliveryOutcome("failed", error_message=sanitize_error_message(str(exc), secret))

    redacted = bool(config.get("redacted", True))
    payload = build_webhook_payload(ev, redacted=redacted)
    raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "TrailSentinel/0.1",
        "X-TrailSentinel-Event": ev.event_type,
    }
    if secret:
        sig = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        headers["X-TrailSentinel-Signature-256"] = f"sha256={sig}"

    kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(timeout_s),
        "follow_redirects": False,
        "trust_env": False,
    }
    if transport is not None:
        kwargs["transport"] = transport
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.post(clean_url, content=raw_body, headers=headers)
    except httpx.HTTPError as exc:
        return DeliveryOutcome("failed", error_message=sanitize_error_message(f"Webhook HTTP error: {exc.__class__.__name__}", secret))
    if resp.status_code in (301, 302, 303, 307, 308):
        return DeliveryOutcome("failed", http_status=resp.status_code, error_message="редирект webhook запрещён политикой SSRF")
    if 200 <= resp.status_code < 300:
        return DeliveryOutcome("sent", http_status=resp.status_code)
    return DeliveryOutcome(
        "failed",
        http_status=resp.status_code,
        error_message=sanitize_error_message(f"Webhook HTTP {resp.status_code}", secret),
    )
