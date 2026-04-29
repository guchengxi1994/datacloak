from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .detectors import build_file_report
from .discovery import discover_files
from .extractors import extract_content
from .models import ReportSummary, ScanReport, SkippedItem


def scan_paths(
    cli_inputs: list[str] | None,
    config: dict[str, Any],
    config_path: Path | None,
) -> ScanReport:
    cwd = Path.cwd().resolve()
    base_dir = config_path.parent if config_path is not None else cwd
    path_targets = _select_path_targets(config, cli_inputs)
    skipped_items: list[SkippedItem] = []
    file_reports = []
    summary = ReportSummary(unit_label="files")
    resolved_target_paths: list[str] = []

    for path_target in path_targets:
        resolved_targets = _resolve_targets(path_target["include_paths"], base_dir)
        resolved_target_paths.extend(str(path) for path in resolved_targets)

        discovered_files, skipped = discover_files(resolved_targets, path_target)
        skipped_items.extend(skipped)
        summary.candidate_files += len(discovered_files)

        for discovered_file in discovered_files:
            extracted = extract_content(discovered_file.path, discovered_file.file_type)
            report = build_file_report(
                discovered_file=discovered_file,
                chunks=extracted.chunks,
                warnings=extracted.warnings,
                config=config,
                source_name=path_target["name"],
            )

            if not extracted.chunks and not report:
                reason = "; ".join(extracted.warnings) if extracted.warnings else "no readable content"
                skipped_items.append(
                    SkippedItem(path=discovered_file.display_path, reason=reason)
                )
                continue

            summary.processed_files += 1
            if report is None:
                summary.clean_files += 1
                continue

            summary.risky_files += 1
            summary.total_findings += len(report.findings)
            summary.risk_distribution[report.risk_level] += 1
            file_reports.append(report)

    summary.skipped_files = len(skipped_items)
    file_reports.sort(key=lambda item: item.risk_score, reverse=True)

    return ScanReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        tool_version=__version__,
        targets=resolved_target_paths,
        config_path=str(config_path) if config_path is not None else None,
        summary=summary,
        scan_kind="path",
        metadata={
            "path_target_count": len(path_targets),
        },
        files=file_reports,
        skipped=skipped_items,
    )


def _resolve_targets(raw_inputs: list[str], base_dir: Path) -> list[Path]:
    resolved: list[Path] = []
    for item in raw_inputs:
        path = Path(item).expanduser()
        if not path.is_absolute():
            path = (base_dir / path).resolve()
        else:
            path = path.resolve()
        resolved.append(path)
    return resolved


def _select_path_targets(
    config: dict[str, Any],
    cli_inputs: list[str] | None,
) -> list[dict[str, Any]]:
    if cli_inputs:
        base_target = config["targets"]["paths"][0] if config["targets"]["paths"] else {
            "exclude_paths": [],
            "include_extensions": [],
            "include_file_patterns": [],
            "max_file_size_mb": 20,
            "follow_symlinks": False,
        }
        return [
            {
                "name": "cli_inputs",
                "enabled": True,
                "include_paths": cli_inputs,
                "exclude_paths": list(base_target["exclude_paths"]),
                "include_extensions": list(base_target["include_extensions"]),
                "include_file_patterns": list(base_target["include_file_patterns"]),
                "max_file_size_mb": int(base_target["max_file_size_mb"]),
                "follow_symlinks": bool(base_target["follow_symlinks"]),
            }
        ]

    return [
        target
        for target in config["targets"]["paths"]
        if target["enabled"]
    ]
