from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class HttpObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status_code: int
    url: str
    headers: dict[str, str]
    title: str | None = None
    technologies: list[str] = Field(default_factory=list)
    content_hash: str | None = None
    content_length: int


class DnsObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str
    addresses: list[str]
    resolved_at: str


class TlsObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str
    port: int
    subject: dict[str, str]
    issuer: dict[str, str]
    not_before: str | None
    not_after: str | None
    serial_number: str | None
    sha256_fingerprint: str | None
