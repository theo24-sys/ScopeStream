from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class LedgerStatus(str, Enum):
    UNTESTED = "UNTESTED"
    TESTED = "TESTED"
    DEAD_END = "DEAD_END"
    LEAD = "LEAD"
    CONFIRMED = "CONFIRMED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class LedgerEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    program_id: str
    asset_identifier: str
    endpoint: str | None = None
    test_class: str
    status: LedgerStatus
    notes: str = ""
    updated_at: str


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    program_id: str
    asset_identifier: str
    title: str = Field(min_length=1)
    classification: str = Field(min_length=1)
    description: str = Field(min_length=1)
    reproduction: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    remediation: str = Field(min_length=1)
    suggested_severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    confirmed_by_researcher: bool
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: str

    @model_validator(mode="after")
    def require_confirmed_cvss_review(self) -> Finding:
        if self.cvss_score is not None and self.cvss_vector is None:
            raise ValueError("CVSS score requires an explainable CVSS vector")
        return self
