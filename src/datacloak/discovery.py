from __future__ import annotations

import os
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from .models import SkippedItem


@dataclass(slots=True)
class DiscoveredFile:
    path: Path
    display_path: str
    size_bytes: int
    file_type: str


def discover_files(
    targets: list[Path],
    target_config: dict[str, Any],
) -> tuple[list[DiscoveredFile], list[SkippedItem]]:
    discovered: list[DiscoveredFile] = []
    skipped: list[SkippedItem] = []
    workspace = Path.cwd().resolve()

    for target in targets:
        resolved = target.resolve()
        if not resolved.exists():
            skipped.append(SkippedItem(path=str(resolved), reason="target does not exist"))
            continue

        if resolved.is_file():
            if _should_include_file(resolved, target_config, force_include=True):
                size_ok, reason = _check_file_size(resolved, target_config)
                if size_ok:
                    discovered.append(_build_discovered_file(resolved, workspace))
                else:
                    skipped.append(SkippedItem(path=str(resolved), reason=reason))
            continue

        follow_symlinks = bool(target_config["follow_symlinks"])
        for current_root, dirnames, filenames in os.walk(resolved, followlinks=follow_symlinks):
            current_path = Path(current_root)
            relative_root = _safe_relative(current_path, resolved)

            dirnames[:] = [
                directory
                for directory in dirnames
                if not _is_excluded(relative_root / directory, target_config)
            ]

            for filename in filenames:
                file_path = current_path / filename
                relative_path = _safe_relative(file_path, resolved)
                if _is_excluded(relative_path, target_config):
                    continue
                if not _should_include_file(file_path, target_config):
                    continue

                size_ok, reason = _check_file_size(file_path, target_config)
                if not size_ok:
                    skipped.append(
                        SkippedItem(path=str(file_path.resolve()), reason=reason)
                    )
                    continue

                discovered.append(_build_discovered_file(file_path, workspace))

    return discovered, skipped


def _build_discovered_file(path: Path, workspace: Path) -> DiscoveredFile:
    resolved = path.resolve()
    try:
        display_path = str(resolved.relative_to(workspace))
    except ValueError:
        display_path = str(resolved)

    return DiscoveredFile(
        path=resolved,
        display_path=display_path.replace("\\", "/"),
        size_bytes=resolved.stat().st_size,
        file_type=_detect_file_type(resolved),
    )


def _detect_file_type(path: Path) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()

    if name == ".env" or name.startswith(".env."):
        return "env"
    if suffix == ".docx":
        return "docx"
    if suffix == ".pdf":
        return "pdf"
    if suffix in {".json", ".yaml", ".yml", ".toml", ".ini", ".properties"}:
        return "config"
    if suffix in {".py", ".js", ".ts", ".java", ".go"}:
        return "code"
    if suffix in {".md", ".txt", ".csv"}:
        return "text"
    return "other"


def _check_file_size(path: Path, target_config: dict[str, Any]) -> tuple[bool, str]:
    max_size_bytes = int(target_config["max_file_size_mb"]) * 1024 * 1024
    size_bytes = path.stat().st_size
    if size_bytes > max_size_bytes:
        return False, f"file exceeds size limit ({size_bytes} bytes)"
    return True, ""


def _should_include_file(
    path: Path,
    target_config: dict[str, Any],
    force_include: bool = False,
) -> bool:
    if force_include:
        return True

    extensions = target_config["include_extensions"]
    patterns = target_config["include_file_patterns"]
    lower_name = path.name.lower()
    suffix = path.suffix.lower()

    if any(fnmatch(lower_name, pattern) for pattern in patterns):
        return True
    if lower_name == ".env" or lower_name.startswith(".env."):
        return any(pattern in {".env", ".env.*"} for pattern in patterns)
    if suffix in extensions:
        return True
    return False


def _is_excluded(relative_path: Path, target_config: dict[str, Any]) -> bool:
    normalized = relative_path.as_posix().lower()
    parts = [part.lower() for part in relative_path.parts]

    for pattern in target_config["exclude_paths"]:
        candidate = pattern.replace("\\", "/").strip().lower().strip("/")
        if not candidate:
            continue
        if fnmatch(normalized, candidate) or fnmatch(relative_path.name.lower(), candidate):
            return True
        if candidate in parts:
            return True
        if normalized == candidate or normalized.startswith(f"{candidate}/"):
            return True
    return False


def _safe_relative(path: Path, base: Path) -> Path:
    try:
        return path.relative_to(base)
    except ValueError:
        return path
