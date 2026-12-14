from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qs, urljoin, urlsplit

from bs4 import BeautifulSoup

from ..gateway import RequestGateway
from ..repositories import ObservationRepository
from ..scope import ScopeDeniedError, validate_url

SENSITIVE_PARAMETER_MARKERS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "apikey",
    "api_key",
    "credential",
    "session",
)


class JavaScriptWorker:
    def __init__(self, gateway: RequestGateway, observations: ObservationRepository) -> None:
        self.gateway = gateway
        self.observations = observations

    async def collect_page(self, page_url: str) -> list[dict[str, object]]:
        response = await self.gateway.get(page_url)
        html = response.content.decode("utf-8", errors="replace")
        soup = BeautifulSoup(html, "html.parser")
        page_endpoints: set[str] = set()
        page_parameters: set[str] = set()
        for element in soup.select("a[href], form[action], script[src], iframe[src]"):
            candidate = element.get("href") or element.get("action") or element.get("src")
            if not candidate:
                continue
            absolute = urljoin(str(response.url), str(candidate))
            try:
                validate_url(absolute, self.gateway.program)
            except ScopeDeniedError:
                continue
            page_endpoints.add(absolute)
            page_parameters.update(parse_qs(urlsplit(absolute).query).keys())

        if page_endpoints or page_parameters:
            safe_parameters = sorted(page_parameters)
            page_data: dict[str, object] = {
                "url": str(response.url),
                "endpoints": sorted(page_endpoints),
                "parameters": safe_parameters,
                "sensitive_parameters": sorted(
                    {
                        name
                        for name in safe_parameters
                        if any(marker in name.lower() for marker in SENSITIVE_PARAMETER_MARKERS)
                    }
                ),
            }
            self.observations.append(
                self.gateway.program.id,
                str(response.url),
                "APPLICATION_SURFACE",
                "javascript_worker",
                "SUCCESS",
                page_data,
            )

        script_sources: set[str] = set()
        for script in soup.find_all("script", src=True):
            candidate = urljoin(str(response.url), str(script.get("src")))
            try:
                validate_url(candidate, self.gateway.program)
            except ScopeDeniedError:
                continue
            script_sources.add(candidate)

        results: list[dict[str, object]] = []
        for script_url in sorted(script_sources):
            script_response = await self.gateway.get(script_url)
            body = script_response.content
            content_hash = hashlib.sha256(body).hexdigest()
            text = body.decode("utf-8", errors="replace")
            endpoints = self.extract_endpoints(text)
            parameters = self.extract_parameters(text)
            endpoint_urls = sorted(
                {
                    urljoin(script_url, endpoint)
                    for endpoint in endpoints
                    if endpoint.startswith(("/", "./", "../", "http://", "https://"))
                }
            )
            safe_parameters = sorted(set(parameters))
            normalized: dict[str, object] = {
                "url": str(script_response.url),
                "content_hash": content_hash,
                "size": len(body),
                "endpoints": endpoint_urls,
                "parameters": safe_parameters,
                "sensitive_parameters": sorted(
                    {
                        name
                        for name in safe_parameters
                        if any(marker in name.lower() for marker in SENSITIVE_PARAMETER_MARKERS)
                    }
                ),
            }
            self.observations.append(
                self.gateway.program.id,
                str(script_response.url),
                "JAVASCRIPT_DISCOVERED",
                "javascript_worker",
                "SUCCESS",
                json.loads(json.dumps(normalized)),
                content_hash,
            )
            results.append(normalized)
        return results

    @staticmethod
    def extract_endpoints(text: str) -> list[str]:
        import re

        patterns = (
            r"""["']((?:https?://|/)[^"' <>{}\\]+)["']""",
            r"""["']((?:\./|\.\./)[^"' <>{}\\]+)["']""",
        )
        endpoints: set[str] = set()
        for pattern in patterns:
            for match in re.findall(pattern, text):
                cleaned = match.rstrip(".,;:")
                if cleaned:
                    endpoints.add(cleaned)
        return sorted(endpoints)

    @staticmethod
    def extract_parameters(text: str) -> list[str]:
        import re

        parameters: set[str] = set()
        for match in re.findall(r"""["']([^"'<>]+?)["']""", text):
            for key in parse_qs(urlsplit(match).query):
                parameters.add(key)
        for key in re.findall(r"[?&]([A-Za-z_][A-Za-z0-9_-]*)=", text):
            parameters.add(key)
        return sorted(parameters)
