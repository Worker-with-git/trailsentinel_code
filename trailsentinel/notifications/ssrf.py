from __future__ import annotations

import ipaddress
import socket
from typing import Callable
from urllib.parse import urlparse

__all__ = ["SsrfBlockedError", "is_disallowed_ip", "validate_webhook_url"]

_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "host.docker.internal",
})

class SsrfBlockedError(ValueError):
    pass

def is_disallowed_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )

def validate_webhook_url(
    url: str,
    *,
    allow_private: bool = False,
    resolver: Callable[..., list] = socket.getaddrinfo,
) -> str:
    raw = (url or "").strip()
    if not raw or len(raw) > 2048:
        raise SsrfBlockedError("URL webhook должен быть непустым и короче 2048 символов")
    try:
        parsed = urlparse(raw)
    except ValueError as exc:
        raise SsrfBlockedError("некорректный URL webhook") from exc

    if parsed.scheme not in ("http", "https"):
        raise SsrfBlockedError("URL webhook допускает только http или https")
    if parsed.username is not None or parsed.password is not None:
        raise SsrfBlockedError("URL webhook не должен содержать логин или пароль")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SsrfBlockedError("в URL webhook отсутствует хост")
    if not allow_private and parsed.scheme != "https":
        raise SsrfBlockedError("внешний URL webhook должен использовать HTTPS")

    if allow_private:
        return raw

    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise SsrfBlockedError(f"хост {host!r} заблокирован политикой защиты от SSRF")

    try:
        direct_ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        if is_disallowed_ip(direct_ip):
            raise SsrfBlockedError("целевой IP webhook относится к приватной/служебной сети (SSRF)")
        return raw

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SsrfBlockedError(f"не удалось разрешить DNS-имя webhook {host!r}") from exc
    if not infos:
        raise SsrfBlockedError(f"DNS не вернул адресов для {host!r}")

    for item in infos:
        ip_str = item[4][0]
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SsrfBlockedError("некорректный IP-адрес в ответе DNS") from exc
        if is_disallowed_ip(resolved_ip):
            raise SsrfBlockedError("DNS-имя webhook указывает на приватную/служебную сеть (SSRF)")

    return raw
