from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import render_config
from .models import ReportArtifact, ScanReport


def write_reports(
    report: ScanReport,
    config: dict[str, Any],
) -> Path:
    output_root = Path(config["report"]["output_dir"]).expanduser().resolve()
    run_dir = output_root / datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)

    artifacts: list[ReportArtifact] = []

    if config["report"]["write_effective_config"]:
        config_path = run_dir / "effective-config.yaml"
        config_path.write_text(render_config(config), encoding="utf-8")
        artifacts.append(ReportArtifact(kind="effective_config", path=str(config_path)))

    if "json" in config["report"]["formats"]:
        json_path = run_dir / "report.json"
        artifacts.append(ReportArtifact(kind="json_report", path=str(json_path)))

    if "markdown" in config["report"]["formats"]:
        markdown_path = run_dir / "report.md"
        artifacts.append(ReportArtifact(kind="markdown_report", path=str(markdown_path)))

    report.artifacts = artifacts

    for artifact in report.artifacts:
        if artifact.kind == "json_report":
            Path(artifact.path).write_text(
                json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        elif artifact.kind == "markdown_report":
            Path(artifact.path).write_text(_render_markdown(report), encoding="utf-8")

    return run_dir


def render_summary(report: ScanReport, output_dir: Path) -> str:
    artifact_lines = [f"- {artifact.kind}: {artifact.path}" for artifact in report.artifacts]
    risk_lines = [
        f"- {level}: {count}"
        for level, count in report.summary.risk_distribution.items()
        if count
    ] or ["- none"]

    lines = [
        f"Scan target(s): {', '.join(report.targets)}",
        f"Config: {report.config_path or 'builtin default'}",
        f"Candidate files: {report.summary.candidate_files}",
        f"Processed files: {report.summary.processed_files}",
        f"Risky files: {report.summary.risky_files}",
        f"Clean files: {report.summary.clean_files}",
        f"Skipped files: {report.summary.skipped_files}",
        f"Total findings: {report.summary.total_findings}",
        "Risk distribution:",
        *risk_lines,
        f"Output dir: {output_dir}",
        "Artifacts:",
        *artifact_lines,
    ]
    return "\n".join(lines)


def _render_markdown(report: ScanReport) -> str:
    lines = [
        "# Datacloak Scan Report",
        "",
        f"- Generated at: {report.generated_at}",
        f"- Tool version: {report.tool_version}",
        f"- Targets: {', '.join(report.targets)}",
        f"- Config: {report.config_path or 'builtin default'}",
        f"- Candidate files: {report.summary.candidate_files}",
        f"- Processed files: {report.summary.processed_files}",
        f"- Risky files: {report.summary.risky_files}",
        f"- Clean files: {report.summary.clean_files}",
        f"- Skipped files: {report.summary.skipped_files}",
        f"- Total findings: {report.summary.total_findings}",
        "",
        "## Risky Files",
        "",
    ]

    if not report.files:
        lines.append("No risky files were flagged.")
        lines.append("")
    else:
        for file_report in report.files:
            lines.extend(
                [
                    f"### {file_report.path}",
                    "",
                    f"- Type: {file_report.file_type}",
                    f"- Risk: {file_report.risk_level}",
                    f"- Score: {file_report.risk_score}",
                    f"- Findings: {len(file_report.findings)}",
                ]
            )
            if file_report.warnings:
                lines.extend(["- Warnings:"] + [f"  - {warning}" for warning in file_report.warnings])
            lines.append("")

            for finding in file_report.findings:
                lines.extend(
                    [
                        f"- [{finding.severity}] `{finding.rule_id}`",
                        f"  - Category: {finding.category}",
                        f"  - Reason: {finding.reason}",
                        f"  - Suggestion: {finding.suggestion}",
                        f"  - Location: {finding.evidence.location}",
                        f"  - Preview: `{finding.evidence.preview}`",
                    ]
                )
            lines.append("")

    if report.skipped:
        lines.extend(["## Skipped Files", ""])
        for item in report.skipped:
            lines.append(f"- {item.path}: {item.reason}")
        lines.append("")

    return "\n".join(lines)
