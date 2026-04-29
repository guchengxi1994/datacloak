from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

from .defaults import copy_default_config, render_default_config

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


class ConfigError(ValueError):
    pass


def load_config(config_path: str | Path | None) -> tuple[dict[str, Any], Path | None]:
    config = copy_default_config()
    resolved_path: Path | None = None

    if config_path:
        resolved_path = Path(config_path).expanduser().resolve()
        override = _load_config_file(resolved_path)
        _deep_merge(config, override)

    _normalize_config(config)
    return config, resolved_path


def write_default_config(output_path: str | Path, force: bool = False) -> Path:
    destination = Path(output_path).expanduser().resolve()
    if destination.exists() and not force:
        raise ConfigError(f"Config file already exists: {destination}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_default_config(), encoding="utf-8")
    return destination


def render_config(config: dict[str, Any]) -> str:
    return yaml.safe_dump(config, sort_keys=False, allow_unicode=True)


def _load_config_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"Config file does not exist: {path}")

    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    elif suffix == ".json":
        loaded = json.loads(path.read_text(encoding="utf-8"))
    elif suffix == ".toml":
        with path.open("rb") as handle:
            loaded = tomllib.load(handle)
    else:
        raise ConfigError(
            f"Unsupported config format: {path.suffix}. Use .yaml, .yml, .json, or .toml."
        )

    if not isinstance(loaded, dict):
        raise ConfigError("Top-level config content must be a mapping/object.")
    return loaded


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> None:
    for key, value in override.items():
        current = base.get(key)
        if isinstance(current, dict) and isinstance(value, dict):
            _deep_merge(current, value)
        else:
            base[key] = deepcopy(value)


def _normalize_config(config: dict[str, Any]) -> None:
    scan = config.setdefault("scan", {})
    rules = config.setdefault("rules", {})
    report = config.setdefault("report", {})

    scan["include_paths"] = _as_string_list(scan.get("include_paths", ["."])) or ["."]
    scan["exclude_paths"] = _as_string_list(scan.get("exclude_paths", []))
    scan["include_extensions"] = _normalize_suffixes(
        _as_string_list(scan.get("include_extensions", []))
    )
    scan["include_file_patterns"] = [item.lower() for item in _as_string_list(scan.get("include_file_patterns", []))]
    scan["max_file_size_mb"] = int(scan.get("max_file_size_mb", 20))
    scan["follow_symlinks"] = bool(scan.get("follow_symlinks", False))

    rules["path_keywords"] = [item.lower() for item in _as_string_list(rules.get("path_keywords", []))]
    rules["filename_keywords"] = [item.lower() for item in _as_string_list(rules.get("filename_keywords", []))]
    rules["sensitive_keys"] = [item.lower() for item in _as_string_list(rules.get("sensitive_keys", []))]
    rules["content_keywords"] = [item.lower() for item in _as_string_list(rules.get("content_keywords", []))]
    rules["regexes"] = _normalize_regex_rules(rules.get("regexes", []))

    entropy = rules.setdefault("entropy", {})
    entropy["enabled"] = bool(entropy.get("enabled", True))
    entropy["min_length"] = int(entropy.get("min_length", 20))
    entropy["threshold"] = float(entropy.get("threshold", 4.0))

    report["output_dir"] = str(report.get("output_dir", ".datacloak-output"))
    report["formats"] = _normalize_report_formats(report.get("formats", ["json", "markdown"]))
    report["include_snippets"] = bool(report.get("include_snippets", True))
    report["max_snippet_chars"] = int(report.get("max_snippet_chars", 160))
    report["write_effective_config"] = bool(report.get("write_effective_config", True))


def _as_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("Config list fields must be arrays/lists.")
    return [str(item) for item in value if str(item).strip()]


def _normalize_suffixes(items: list[str]) -> list[str]:
    normalized: list[str] = []
    for item in items:
        value = item.strip().lower()
        if not value:
            continue
        if not value.startswith("."):
            value = f".{value}"
        normalized.append(value)
    return normalized


def _normalize_regex_rules(items: Any) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ConfigError("rules.regexes must be a list.")

    normalized: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            raise ConfigError("Each regex rule must be a mapping/object.")
        name = str(item.get("name", "")).strip()
        pattern = str(item.get("pattern", "")).strip()
        if not name or not pattern:
            raise ConfigError("Each regex rule requires non-empty name and pattern.")
        normalized.append(
            {
                "name": name,
                "pattern": pattern,
                "severity": _normalize_severity(item.get("severity", "medium")),
                "category": str(item.get("category", "regex")),
                "ignore_case": bool(item.get("ignore_case", True)),
            }
        )
    return normalized


def _normalize_report_formats(value: Any) -> list[str]:
    formats = [item.lower() for item in _as_string_list(value)]
    allowed = {"json", "markdown"}
    if not formats:
        return ["json", "markdown"]
    invalid = [item for item in formats if item not in allowed]
    if invalid:
        raise ConfigError(f"Unsupported report formats: {', '.join(invalid)}")
    return formats


def _normalize_severity(value: Any) -> str:
    severity = str(value).strip().lower()
    if severity not in {"low", "medium", "high", "critical"}:
        raise ConfigError(f"Unsupported severity level: {severity}")
    return severity
