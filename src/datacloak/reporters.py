from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import render_config
from .models import ReportArtifact, ScanReport


DEFAULT_CONFIG_LABEL = "builtin operational defaults (no detection rules)"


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
    unit_label = report.summary.unit_label
    summary_labels = {
        "candidate": f"Candidate {unit_label}",
        "processed": f"Processed {unit_label}",
        "risky": f"Risky {unit_label}",
        "clean": f"Clean {unit_label}",
        "skipped": f"Skipped {unit_label}",
    }
    metadata_lines = [
        f"- {key}: {value}"
        for key, value in report.metadata.items()
        if value not in (None, "", [], {})
    ]

    lines = [
        f"Scan kind: {report.scan_kind}",
        f"Scan target(s): {', '.join(report.targets)}",
        f"Config: {report.config_path or DEFAULT_CONFIG_LABEL}",
        f"{summary_labels['candidate']}: {report.summary.candidate_files}",
        f"{summary_labels['processed']}: {report.summary.processed_files}",
        f"{summary_labels['risky']}: {report.summary.risky_files}",
        f"{summary_labels['clean']}: {report.summary.clean_files}",
        f"{summary_labels['skipped']}: {report.summary.skipped_files}",
        f"Total findings: {report.summary.total_findings}",
        "Risk distribution:",
        *risk_lines,
    ]
    if metadata_lines:
        lines.extend(
            [
                "Metadata:",
                *metadata_lines,
            ]
        )
    lines.extend(
        [
            f"Output dir: {output_dir}",
            "Artifacts:",
            *artifact_lines,
        ]
    )
    return "\n".join(lines)


def _render_markdown(report: ScanReport) -> str:
    unit_label = report.summary.unit_label
    lines = [
        "# Datacloak Scan Report",
        "",
        f"- Scan kind: {report.scan_kind}",
        f"- Generated at: {report.generated_at}",
        f"- Tool version: {report.tool_version}",
        f"- Targets: {', '.join(report.targets)}",
        f"- Config: {report.config_path or DEFAULT_CONFIG_LABEL}",
        f"- Candidate {unit_label}: {report.summary.candidate_files}",
        f"- Processed {unit_label}: {report.summary.processed_files}",
        f"- Risky {unit_label}: {report.summary.risky_files}",
        f"- Clean {unit_label}: {report.summary.clean_files}",
        f"- Skipped {unit_label}: {report.summary.skipped_files}",
        f"- Total findings: {report.summary.total_findings}",
        "",
    ]

    if report.metadata:
        lines.append("## Metadata")
        lines.append("")
        for key, value in report.metadata.items():
            if value in (None, "", [], {}):
                continue
            lines.append(f"- {key}: {value}")
        lines.append("")

    lines.extend(
        [
            "## Risky Items",
            "",
        ]
    )

    if not report.files:
        lines.append("No risky items were flagged.")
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
                lines.append("- Warnings:")
                for warning in file_report.warnings:
                    lines.append(f"  - {warning}")
            lines.append("")

            for finding in file_report.findings:
                lines.extend(
                    [
                        f"- [{finding.severity}] `{finding.finding_type}`",
                        f"  - Category: {finding.category}",
                        f"  - Reason: {finding.reason}",
                        f"  - Suggestion: {finding.suggestion}",
                        f"  - Location: {finding.evidence.location}",
                        f"  - Preview: `{finding.evidence.preview}`",
                    ]
                )
            lines.append("")

    if report.skipped:
        lines.extend(["## Skipped Items", ""])
        for item in report.skipped:
            lines.append(f"- {item.path}: {item.reason}")
        lines.append("")

    return "\n".join(lines)
