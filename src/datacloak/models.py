from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


SEVERITY_SCORES = {
    "low": 1,
    "medium": 3,
    "high": 6,
    "critical": 10,
}


@dataclass(slots=True)
class ContentChunk:
    text: str
    source_kind: str
    line: int | None = None
    page: int | None = None
    block: str | None = None
    key_path: str | None = None


@dataclass(slots=True)
class ExtractedContent:
    file_type: str
    chunks: list[ContentChunk] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Evidence:
    location: str
    preview: str
    line: int | None = None
    column: int | None = None
    page: int | None = None
    block: str | None = None
    key_path: str | None = None


@dataclass(slots=True)
class Finding:
    finding_type: str
    category: str
    severity: str
    confidence: float
    matched_text: str
    reason: str
    suggestion: str
    evidence: Evidence


@dataclass(slots=True)
class FileReport:
    path: str
    file_type: str
    risk_score: int
    risk_level: str
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SkippedItem:
    path: str
    reason: str


@dataclass(slots=True)
class ReportArtifact:
    kind: str
    path: str


@dataclass(slots=True)
class ReportSummary:
    candidate_files: int = 0
    processed_files: int = 0
    risky_files: int = 0
    clean_files: int = 0
    skipped_files: int = 0
    total_findings: int = 0
    unit_label: str = "files"
    risk_distribution: dict[str, int] = field(
        default_factory=lambda: {
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        }
    )


@dataclass(slots=True)
class ScanReport:
    generated_at: str
    tool_version: str
    targets: list[str]
    config_path: str | None
    summary: ReportSummary
    scan_kind: str = "path"
    metadata: dict[str, Any] = field(default_factory=dict)
    files: list[FileReport] = field(default_factory=list)
    skipped: list[SkippedItem] = field(default_factory=list)
    artifacts: list[ReportArtifact] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
