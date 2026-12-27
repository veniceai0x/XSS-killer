from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


class UnsafeTarget(ValueError):
    pass


@dataclass(frozen=True)
class Origin:
    scheme: str
    hostname: str
    port: int

    @classmethod
    def from_url(cls, url: str) -> "Origin":
        normalized = normalize_target(url)
        parts = urlsplit(normalized)
        return cls(parts.scheme, parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80))

    def matches(self, url: str) -> bool:
        try:
            other = Origin.from_url(url)
        except UnsafeTarget:
            return False
        return self == other


def _loopback_hostname(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _assert_resolves_loopback(hostname: str, port: int) -> None:
    try:
        addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTarget(f"Target hostname cannot be resolved: {hostname}") from exc
    if not addresses:
        raise UnsafeTarget(f"Target hostname cannot be resolved: {hostname}")
    for address in addresses:
        raw = address[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise UnsafeTarget(f"Target resolves to an invalid address: {raw}") from exc
        if not ip.is_loopback:
            raise UnsafeTarget("Target must resolve only to loopback addresses")


def normalize_target(url: str) -> str:
    value = (url or "").strip()
    if not value:
        raise UnsafeTarget("A target URL is required")
    if "://" not in value:
        value = "http://" + value
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"}:
        raise UnsafeTarget("Only HTTP and HTTPS targets are allowed")
    if not parts.hostname:
        raise UnsafeTarget("Target URL must include a hostname")
    if parts.username or parts.password:
        raise UnsafeTarget("Credentials in target URLs are not allowed")
    if not _loopback_hostname(parts.hostname):
        raise UnsafeTarget("Only loopback targets are allowed")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeTarget("Target URL contains an invalid port") from exc
    _assert_resolves_loopback(parts.hostname, port)
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def ensure_same_origin(url: str, origin: Origin) -> str:
    normalized = normalize_target(url)
    if not origin.matches(normalized):
        raise UnsafeTarget("Redirects and discovered URLs must stay on the original loopback origin")
    return normalized


def is_static_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".zip"))
