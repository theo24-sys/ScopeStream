from __future__ import annotations

import asyncio
import ipaddress
import math
import socket
import ssl
import time
from collections import deque
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

import httpx

from .config import ProgramConfig
from .repositories import AuditRepository
from .scope import ScopeDeniedError, validate_url


class GatewayDeniedError(ScopeDeniedError):
    pass


class PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """Routes every request to a prevalidated address without re-resolution."""

    def __init__(
        self,
        pinned_addresses: dict[str, str],
        delegate: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.pinned_addresses = pinned_addresses
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = True
        ssl_context.verify_mode = ssl.CERT_REQUIRED
        self.delegate = delegate or httpx.AsyncHTTPTransport(
            verify=ssl_context,
            trust_env=False,
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        hostname = request.url.host
        address = self.pinned_addresses.get(hostname)
        if address is None:
            raise GatewayDeniedError(
                f"no validated destination pin is available for '{hostname}'"
            )

        pinned_url = request.url.copy_with(host=address)
        headers = request.headers.copy()
        host_header = hostname
        if request.url.port is not None:
            host_header = f"{hostname}:{request.url.port}"
        headers["host"] = host_header

        extensions = dict(request.extensions)
        extensions["sni_hostname"] = hostname
        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=headers,
            content=b"",
            extensions=extensions,
        )
        return await self.delegate.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        await self.delegate.aclose()


class RequestGateway:
    """Centralized, fail-closed network gateway for all HTTP operations."""

    def __init__(
        self,
        program: ProgramConfig,
        audit: AuditRepository,
        *,
        resolver: Callable[..., Iterable[Any]] = socket.getaddrinfo,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.program = program
        self.audit = audit
        self.resolver = resolver
        self.client = client
        self._request_times: deque[float] = deque()
        self._request_limit = max(1, math.ceil(program.network_policy.max_requests_per_second))
        self._semaphore = asyncio.Semaphore(program.network_policy.max_concurrency)
        self._kill_switch = False
        self._active_tasks: set[asyncio.Task[Any]] = set()

    def trip_kill_switch(self) -> None:
        self._kill_switch = True
        for task in tuple(self._active_tasks):
            task.cancel()

    def utc_now(self) -> str:
        return datetime.now(UTC).isoformat(timespec="microseconds")

    def resolve_and_validate(self, hostname: str) -> list[str]:
        """Resolve and validate a hostname before any network operation."""
        return self._resolve_and_validate(hostname)

    async def close(self) -> None:
        if self.client is not None:
            await self.client.aclose()

    def _deny(self, action: str, url: str, reason: str) -> None:
        current_task = asyncio.current_task()
        if current_task is not None:
            self._active_tasks.discard(current_task)
        self.audit.record(
            action=action,
            outcome="denied",
            program_id=self.program.id,
            target=url,
            metadata={"reason": reason},
        )
        raise GatewayDeniedError(reason)

    async def _wait_for_rate_limit(self) -> None:
        limit = self.program.network_policy.max_requests_per_second
        interval = 1.0 / limit
        while True:
            now = time.monotonic()
            while self._request_times and now - self._request_times[0] >= 1.0:
                self._request_times.popleft()
            if len(self._request_times) < self._request_limit:
                self._request_times.append(now)
                return
            await asyncio.sleep(interval)

    def _resolve_and_validate(self, hostname: str) -> list[str]:
        try:
            records = self.resolver(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise GatewayDeniedError(f"DNS resolution failed for '{hostname}'") from exc

        addresses: set[str] = set()
        for _family, _type, _proto, _canonname, sockaddr in records:
            addresses.add(sockaddr[0])
        if not addresses:
            raise GatewayDeniedError(f"DNS resolution returned no addresses for '{hostname}'")

        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError as exc:
                raise GatewayDeniedError(f"invalid resolved address '{address}'") from exc
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped

            if (
                ip.is_unspecified
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_link_local
            ):
                raise GatewayDeniedError(f"resolved address '{address}' is not permitted")
            if (
                self.program.network_policy.mode == "local_only"
                and not (ip.is_loopback or ip.is_private)
            ):
                raise GatewayDeniedError(
                    f"resolved address '{address}' is outside local-only policy"
                )
            if (
                self.program.network_policy.deny_private_networks
                and (ip.is_private or ip.is_loopback)
            ):
                raise GatewayDeniedError(
                    f"resolved address '{address}' is denied by network policy"
                )
        return sorted(addresses)

    async def get(self, url: str) -> httpx.Response:
        current_task = asyncio.current_task()
        if current_task is not None:
            self._active_tasks.add(current_task)
        if self._kill_switch:
            self._deny("http_get", url, "kill switch is active")

        try:
            _scheme, hostname, _port = validate_url(url, self.program)
        except ScopeDeniedError as exc:
            self._deny("http_get", url, str(exc))

        addresses = self._resolve_and_validate(hostname)
        pinned_addresses = {hostname: addresses[0]}
        await self._wait_for_rate_limit()

        async with self._semaphore:
            timeout = httpx.Timeout(self.program.network_policy.request_timeout_seconds)
            delegate: httpx.AsyncBaseTransport | None = None
            if self.client is not None:
                delegate = getattr(self.client, "_transport", None)
            pinned_transport = PinnedAsyncTransport(pinned_addresses, delegate)
            client = httpx.AsyncClient(
                transport=pinned_transport,
                follow_redirects=False,
                timeout=timeout,
                trust_env=False,
            )
            owns_client = True
            try:
                response = await client.get(url)
                for redirect_count in range(10):
                    if response.status_code not in {301, 302, 303, 307, 308}:
                        break
                    location = response.headers.get("location")
                    if not location:
                        break
                    redirected = httpx.URL(url).join(location)
                    try:
                        _redirect_scheme, redirect_host, _redirect_port = validate_url(
                            str(redirected),
                            self.program,
                        )
                    except ScopeDeniedError as exc:
                        self._deny("http_redirect", str(redirected), str(exc))
                    redirect_addresses = self._resolve_and_validate(redirect_host)
                    pinned_addresses[redirect_host] = redirect_addresses[0]
                    await self._wait_for_rate_limit()
                    response = await client.get(str(redirected))
                    url = str(redirected)
                else:
                    self._deny("http_redirect", url, "redirect limit exceeded")

                self.audit.record(
                    action="http_get",
                    outcome="success",
                    program_id=self.program.id,
                    target=url,
                    metadata={"status_code": response.status_code},
                )
                return response
            except httpx.HTTPError as exc:
                self.audit.record(
                    action="http_get",
                    outcome="error",
                    program_id=self.program.id,
                    target=url,
                    metadata={"error": type(exc).__name__},
                )
                raise
            finally:
                if owns_client:
                    await client.aclose()
                if current_task is not None:
                    self._active_tasks.discard(current_task)
