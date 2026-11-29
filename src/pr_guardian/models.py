"""Domain models for PR Guardian audits and API contracts."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Finding(BaseModel):
    """Single security, prompt-injection, or chaos finding in a PR."""

    rule_id: str
    category: Literal[
        "prompt_injection",
        "secret_leak",
        "unicode_obfuscation",
        "dangerous_pattern",
    ]
    severity: Severity
    file_path: str
    line_hint: str
    description: str
    evidence: str
    recommendation: str


class AuditReport(BaseModel):
    """Complete audit report for a GitHub Pull Request."""

    owner: str
    repo: str
    pr_number: int
    pr_title: str
    verdict: Literal["PASS", "WARN", "BLOCK"]
    findings: list[Finding] = Field(default_factory=list)
    files_scanned: int = 0
    comment_posted: bool = False
    comment_url: str | None = None
    gateway_mode: str = "sprite-connector-gateway"
    audited_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class AuditRequest(BaseModel):
    """Manual audit request payload."""

    owner: str = Field(min_length=1)
    repo: str = Field(min_length=1)
    pr_number: int = Field(ge=1)
    post_comment: bool = True
    simulate_hijack_probe: bool = False
