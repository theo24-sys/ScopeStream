from __future__ import annotations

from urllib.parse import urlsplit

from .config import ProgramConfig


class ScopeDeniedError(ValueError):
    pass


def _canonical_hostname(hostname: str) -> str:
    return hostname.rstrip(".").lower()


def _host_matches(hostname: str, rule: str) -> bool:
    hostname = _canonical_hostname(hostname)
    rule = _canonical_hostname(rule)
    if rule.startswith("*."):
        suffix = rule[2:]
        return hostname.endswith("." + suffix)
    return hostname == rule


def validate_hostname(hostname: str, program: ProgramConfig) -> str:
    canonical = _canonical_hostname(hostname)
    if not canonical:
        raise ScopeDeniedError("target hostname is empty")

    if any(_host_matches(canonical, rule) for rule in program.scope.exclude):
        raise ScopeDeniedError(f"target '{canonical}' is excluded")
    if not any(_host_matches(canonical, rule) for rule in program.scope.include):
        raise ScopeDeniedError(f"target '{canonical}' is outside program scope")
    return canonical


def validate_url(url: str, program: ProgramConfig) -> tuple[str, str, int]:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise ScopeDeniedError("only HTTP and HTTPS targets are allowed")
    if not parts.hostname:
        raise ScopeDeniedError("target URL has no hostname")
    hostname = validate_hostname(parts.hostname, program)

    port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    if port not in program.network_policy.allowed_ports:
        raise ScopeDeniedError(f"port {port} is not allowed")
    return parts.scheme, hostname, port
