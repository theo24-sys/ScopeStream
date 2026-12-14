from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ScopeRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)

    @field_validator("include", "exclude", mode="before")
    @classmethod
    def normalize_optional_lists(cls, value: object) -> object:
        return [] if value is None else value


class NetworkPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["local_only"] = "local_only"
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443, 3000, 8000, 8080])
    deny_private_networks: bool = True
    max_requests_per_second: float = Field(default=2.0, gt=0)
    max_concurrency: int = Field(default=2, ge=1)
    request_timeout_seconds: float = Field(default=10.0, gt=0)
    allow_untrusted_tls: bool = False
    tls_ca_file: str | None = None

    @field_validator("allowed_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        if not ports:
            raise ValueError("allowed_ports must not be empty")
        if any(port < 1 or port > 65535 for port in ports):
            raise ValueError("allowed_ports contains an invalid port")
        return sorted(set(ports))


class ProgramConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=200)
    authorized: bool
    scope: ScopeRule
    network_policy: NetworkPolicy = Field(default_factory=NetworkPolicy)
    active_checks_enabled: bool = False

    @model_validator(mode="after")
    def require_authorization(self) -> ProgramConfig:
        if not self.authorized:
            raise ValueError("a program must explicitly set authorized=true")
        if not self.scope.include:
            raise ValueError("scope.include must contain at least one authorized target")
        return self


def load_program_config(path: str | Path) -> ProgramConfig:
    config_path = Path(path)
    if not config_path.is_file():
        raise ValueError(f"program configuration not found: {config_path}")
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML configuration: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError("program configuration must be a YAML mapping")
    return ProgramConfig.model_validate(data)
