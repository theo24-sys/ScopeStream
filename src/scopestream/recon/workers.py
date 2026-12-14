from __future__ import annotations

import hashlib
import json
import socket
import ssl
from typing import Any

import httpx
from bs4 import BeautifulSoup

from ..gateway import GatewayDeniedError, RequestGateway
from ..repositories import ObservationRepository
from ..scope import ScopeDeniedError, validate_hostname, validate_url
from .identification import identify_technologies
from .models import DnsObservation, HttpObservation, TlsObservation


class HttpWorker:
    def __init__(self, gateway: RequestGateway, observations: ObservationRepository) -> None:
        self.gateway = gateway
        self.observations = observations

    async def collect(self, url: str) -> HttpObservation:
        response = await self.gateway.get(url)
        body = response.content
        content_hash = hashlib.sha256(body).hexdigest()
        headers = self._redact_headers(response.headers)
        html = body.decode("utf-8", errors="replace")
        title = self._extract_title(html)
        technologies = identify_technologies(headers, html)
        result = HttpObservation(
            status_code=response.status_code,
            url=str(response.url),
            headers=headers,
            title=title,
            technologies=technologies,
            content_hash=content_hash,
            content_length=len(body),
        )
        self.observations.append(
            self.gateway.program.id,
            str(response.url),
            "HTTP_METADATA",
            "http_worker",
            "SUCCESS",
            json.loads(result.model_dump_json()),
            content_hash,
        )
        return result

    @staticmethod
    def _extract_title(html: str) -> str | None:
        soup = BeautifulSoup(html, "html.parser")
        title = soup.title
        if title is None:
            return None
        text = title.get_text(" ", strip=True)
        return text or None

    @staticmethod
    def _redact_headers(headers: httpx.Headers) -> dict[str, str]:
        sensitive = ("cookie", "set-cookie", "authorization", "proxy-authorization")
        allowed = (
            "server",
            "date",
            "content-type",
            "content-length",
            "cache-control",
            "etag",
            "last-modified",
            "location",
            "x-powered-by",
            "strict-transport-security",
        )
        redacted: dict[str, str] = {}
        for key, value in headers.items():
            normalized = key.lower()
            if normalized in sensitive:
                redacted[normalized] = "[REDACTED]"
            elif normalized in allowed:
                redacted[normalized] = value
        return redacted


class DnsWorker:
    def __init__(self, gateway: RequestGateway, observations: ObservationRepository) -> None:
        self.gateway = gateway
        self.observations = observations

    def collect(self, hostname: str) -> DnsObservation:
        try:
            validate_hostname(hostname, self.gateway.program)
        except ScopeDeniedError as exc:
            raise GatewayDeniedError(str(exc)) from exc
        addresses = self.gateway.resolve_and_validate(hostname)
        resolved_at = self.gateway.utc_now()
        result = DnsObservation(
            hostname=hostname,
            addresses=addresses,
            resolved_at=resolved_at,
        )
        self.observations.append(
            self.gateway.program.id,
            hostname,
            "DNS_RECORDS",
            "dns_worker",
            "SUCCESS",
            json.loads(result.model_dump_json()),
        )
        return result


class TlsWorker:
    def __init__(self, gateway: RequestGateway, observations: ObservationRepository) -> None:
        self.gateway = gateway
        self.observations = observations

    def collect(self, url: str) -> TlsObservation:
        scheme, hostname, port = validate_url(url, self.gateway.program)
        if scheme != "https":
            raise ScopeDeniedError("TLS metadata collection requires an HTTPS URL")

        addresses = self.gateway.resolve_and_validate(hostname)
        result = self._certificate(hostname, port, addresses[0])
        self.observations.append(
            self.gateway.program.id,
            hostname,
            "TLS_CERTIFICATE",
            "tls_worker",
            "SUCCESS",
            json.loads(result.model_dump_json()),
            result.sha256_fingerprint,
        )
        return result

    @staticmethod
    def _flatten_name(name: tuple[tuple[str, str], ...] | Any) -> dict[str, str]:
        flat: dict[str, str] = {}
        if isinstance(name, tuple):
            for item in name:
                if isinstance(item, tuple) and len(item) == 2:
                    key, value = item
                    flat[str(key)] = str(value)
        return flat

    def _certificate(self, hostname: str, port: int, address: str) -> TlsObservation:
        context = self._create_tls_context()

        timeout = self.gateway.program.network_policy.request_timeout_seconds
        with (
            socket.create_connection((address, port), timeout=timeout) as raw_socket,
            context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket,
        ):
            der = tls_socket.getpeercert(binary_form=True)
            cert = tls_socket.getpeercert()

        if der is None:
            raise ScopeDeniedError("TLS peer returned no certificate")

        subject = cert.get("subject", ()) if cert else ()
        issuer = cert.get("issuer", ()) if cert else ()
        fingerprint = hashlib.sha256(der).hexdigest()
        not_before = self._optional_cert_string(cert, "notBefore")
        not_after = self._optional_cert_string(cert, "notAfter")
        serial_number = self._optional_cert_string(cert, "serialNumber")
        return TlsObservation(
            hostname=hostname,
            port=port,
            subject=self._flatten_name(subject),
            issuer=self._flatten_name(issuer),
            not_before=not_before,
            not_after=not_after,
            serial_number=serial_number,
            sha256_fingerprint=fingerprint,
        )

    def _create_tls_context(self) -> ssl.SSLContext:
        ca_file = self.gateway.program.network_policy.tls_ca_file
        context = ssl.create_default_context(cafile=ca_file)
        if self.gateway.program.network_policy.allow_untrusted_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
        return context

    @staticmethod
    def _optional_cert_string(cert: Any, key: str) -> str | None:
        if not isinstance(cert, dict):
            return None
        value = cert.get(key)
        return value if isinstance(value, str) else None
