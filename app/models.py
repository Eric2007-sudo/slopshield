from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanMode(str, Enum):
    URL = "url"
    GITHUB = "github"
    DEMO = "demo"


class Finding(BaseModel):
    id: str
    category: str  # secret, sourcemap, headers, exposure, slopsquatting, ast, supabase
    severity: Severity
    title: str
    location: str
    evidence: str  # Always redacted/safe snippet
    recommendation: str
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    triaged_as_false_positive: bool = False
    triage_note: Optional[str] = None


class PackageAudit(BaseModel):
    ecosystem: str  # npm | pypi
    name: str
    version_spec: str = ""
    status: str  # safe | hallucinated | suspicious_new | typosquat | unknown
    risk_level: Severity = Severity.INFO
    created_at: Optional[str] = None
    age_days: Optional[int] = None
    weekly_downloads: Optional[int] = None
    similar_popular: Optional[str] = None
    note: str = ""


class SandboxExecutionInfo(BaseModel):
    used_luxor: bool = False
    mode: str = "native_async"  # luxor_sandbox | native_async
    duration_ms: int = 0
    notes: str = ""


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=500, description="Public HTTPS URL or GitHub repo URL")
    authorized: bool = Field(default=True, description="User confirms target is owned or authorized for read-only scan")
    use_luxor: bool = Field(default=True, description="Use Luxor cloud sandbox when configured")
    force_refresh: bool = Field(default=False, description="Bypass recent scan cache")


class ScanReport(BaseModel):
    scan_id: str
    target: str
    normalized_target: str
    mode: ScanMode
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: int = 0
    score: int = Field(default=100, ge=0, le=100)
    grade: str = "A+"
    verdict_badge: str = "Nice List · Ship Ready"
    roast_summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    packages_audited: list[PackageAudit] = Field(default_factory=list)
    checked_surfaces: list[str] = Field(default_factory=list)
    fix_prompt_md: str = ""
    unified_patch: str = ""
    triage_engine: str = "deterministic"  # gemini-4-hydrogen | deterministic
    sandbox: SandboxExecutionInfo = Field(default_factory=SandboxExecutionInfo)
    cached: bool = False
    delete_token: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.triaged_as_false_positive]
