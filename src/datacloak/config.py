from __future__ import annotations

import json
import os
import re
from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

from .defaults import copy_user_config_base, render_default_config

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


class ConfigError(ValueError):
    pass


REGEX_RULE_SCOPES = {
    "content",
    "db_schema",
    "file_content",
    "filename",
    "path",
}

POLICY_ACTIONS = {
    "downgrade",
    "ignore",
    "replace_reason",
    "replace_severity",
    "replace_suggestion",
    "upgrade",
}


def load_config(config_path: str | Path | None) -> tuple[dict[str, Any], Path | None]:
    config = copy_user_config_base()
    resolved_path: Path | None = None

    if config_path:
        resolved_path = Path(config_path).expanduser().resolve()
        override = _load_config_file(resolved_path)
        _deep_merge(config, override)

    _normalize_config(config)
    return config, resolved_path


def write_default_config(
    output_path: str | Path,
    force: bool = False,
    full: bool = False,
) -> Path:
    destination = Path(output_path).expanduser().resolve()
    if destination.exists() and not force:
        raise ConfigError(f"Config file already exists: {destination}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_default_config(full=full), encoding="utf-8")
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
    database = config.setdefault("database", {})
    allowlists = config.setdefault("allowlists", [])
    overrides = config.setdefault("overrides", {})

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

    database["sources"] = _normalize_database_sources(database.get("sources", []))
    config["allowlists"] = _normalize_allowlists(allowlists)
    config["overrides"] = _normalize_overrides(overrides)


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
        ignore_case = bool(item.get("ignore_case", True))
        flags = re.IGNORECASE if ignore_case else 0
        try:
            re.compile(pattern, flags)
        except re.error as exc:
            raise ConfigError(
                f"Regex rule '{name}' has an invalid pattern: {exc}"
            ) from exc

        scopes = _normalize_regex_scopes(item.get("scopes", ["content"]), name)
        normalized.append(
            {
                "name": name,
                "pattern": pattern,
                "severity": _normalize_severity(item.get("severity", "medium")),
                "category": str(item.get("category", "regex")),
                "ignore_case": ignore_case,
                "enabled": bool(item.get("enabled", True)),
                "reason": str(item.get("reason", "")).strip(),
                "suggestion": str(item.get("suggestion", "")).strip(),
                "scopes": scopes,
                "resource_types": [
                    entry.lower()
                    for entry in _as_string_list(item.get("resource_types", []))
                ],
                "db_sources": [
                    entry.lower()
                    for entry in _as_string_list(item.get("db_sources", []))
                ],
                "confidence": _normalize_confidence(item.get("confidence", 0.97), name),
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


def _normalize_regex_scopes(value: Any, rule_name: str) -> list[str]:
    scopes = [entry.lower() for entry in _as_string_list(value)]
    if not scopes:
        raise ConfigError(f"Regex rule '{rule_name}' must define at least one scope.")

    invalid = [scope for scope in scopes if scope not in REGEX_RULE_SCOPES]
    if invalid:
        raise ConfigError(
            f"Regex rule '{rule_name}' has unsupported scopes: {', '.join(invalid)}"
        )
    return scopes


def _normalize_confidence(value: Any, rule_name: str) -> float:
    try:
        confidence = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(
            f"Regex rule '{rule_name}' has an invalid confidence value: {value}"
        ) from exc

    if not 0.0 <= confidence <= 1.0:
        raise ConfigError(
            f"Regex rule '{rule_name}' must have confidence between 0.0 and 1.0."
        )
    return confidence


def _normalize_allowlists(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("allowlists must be a list.")

    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(value, start=1):
        if not isinstance(item, dict):
            raise ConfigError("Each allowlist entry must be a mapping/object.")

        name = str(item.get("name", "")).strip() or f"allowlist_{index}"
        normalized.append(
            {
                "name": name,
                "enabled": bool(item.get("enabled", True)),
                "rule_ids": _normalize_rule_ids(item.get("rule_ids", [])),
                "categories": _normalize_lower_list(item.get("categories", [])),
                "match_patterns": _normalize_regex_pattern_list(
                    item.get("match_patterns", []),
                    owner_label=f"allowlist '{name}'",
                    field_name="match_patterns",
                ),
                "resource_types": _normalize_lower_list(item.get("resource_types", [])),
                "db_sources": _normalize_lower_list(item.get("db_sources", [])),
                "path_sources": _normalize_lower_list(item.get("path_sources", [])),
                "path_patterns": _normalize_lower_list(item.get("path_patterns", [])),
                "key_paths": _normalize_lower_list(item.get("key_paths", [])),
                "scopes": _normalize_optional_scopes(
                    item.get("scopes", []),
                    owner_label=f"allowlist '{name}'",
                ),
            }
        )

    return normalized


def _normalize_overrides(value: Any) -> dict[str, dict[str, list[dict[str, Any]]]]:
    if value is None:
        return {
            "path_sources": {},
            "database_sources": {},
        }
    if not isinstance(value, dict):
        raise ConfigError("overrides must be a mapping/object.")

    return {
        "path_sources": _normalize_override_sources(
            value.get("path_sources", {}),
            source_kind="path",
        ),
        "database_sources": _normalize_override_sources(
            value.get("database_sources", {}),
            source_kind="database",
        ),
    }


def _normalize_override_sources(
    value: Any,
    source_kind: str,
) -> dict[str, list[dict[str, Any]]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"overrides.{source_kind}_sources must be a mapping/object.")

    normalized: dict[str, list[dict[str, Any]]] = {}
    for source_name, source_config in value.items():
        if not isinstance(source_config, dict):
            raise ConfigError(
                f"overrides.{source_kind}_sources.{source_name} must be a mapping/object."
            )
        normalized[str(source_name).strip().lower()] = _normalize_rule_overrides(
            source_config.get("rule_overrides", []),
            owner_label=f"{source_kind} source '{source_name}'",
        )
    return normalized


def _normalize_rule_overrides(
    value: Any,
    owner_label: str,
) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{owner_label} rule_overrides must be a list.")

    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(value, start=1):
        if not isinstance(item, dict):
            raise ConfigError(f"Each rule override in {owner_label} must be a mapping/object.")

        name = str(item.get("name", "")).strip() or f"{owner_label} override {index}"
        action = str(item.get("action", "")).strip().lower()
        if action not in POLICY_ACTIONS:
            raise ConfigError(
                f"Rule override '{name}' in {owner_label} must declare a valid action: {', '.join(sorted(POLICY_ACTIONS))}"
            )

        severity = item.get("severity")
        reason = str(item.get("reason", "")).strip()
        suggestion = str(item.get("suggestion", "")).strip()
        if action == "replace_severity":
            if severity is None:
                raise ConfigError(
                    f"Rule override '{name}' in {owner_label} requires severity for action 'replace_severity'."
                )
            normalized_severity = _normalize_severity(severity)
        else:
            normalized_severity = (
                _normalize_severity(severity) if severity is not None else None
            )

        if action == "replace_reason" and not reason:
            raise ConfigError(
                f"Rule override '{name}' in {owner_label} requires reason for action 'replace_reason'."
            )
        if action == "replace_suggestion" and not suggestion:
            raise ConfigError(
                f"Rule override '{name}' in {owner_label} requires suggestion for action 'replace_suggestion'."
            )

        normalized.append(
            {
                "name": name,
                "enabled": bool(item.get("enabled", True)),
                "action": action,
                "rule_ids": _normalize_rule_ids(item.get("rule_ids", item.get("rule_id", []))),
                "categories": _normalize_lower_list(item.get("categories", [])),
                "match_patterns": _normalize_regex_pattern_list(
                    item.get("match_patterns", []),
                    owner_label=f"rule override '{name}'",
                    field_name="match_patterns",
                ),
                "resource_types": _normalize_lower_list(item.get("resource_types", [])),
                "path_patterns": _normalize_lower_list(item.get("path_patterns", [])),
                "key_paths": _normalize_lower_list(item.get("key_paths", [])),
                "scopes": _normalize_optional_scopes(
                    item.get("scopes", []),
                    owner_label=f"rule override '{name}'",
                ),
                "severity": normalized_severity,
                "reason": reason,
                "suggestion": suggestion,
            }
        )

    return normalized


def _normalize_rule_ids(value: Any) -> list[str]:
    if isinstance(value, str):
        items = [value]
    else:
        items = _as_string_list(value)
    return [item.lower() for item in items]


def _normalize_lower_list(value: Any) -> list[str]:
    return [item.lower() for item in _as_string_list(value)]


def _normalize_regex_pattern_list(
    value: Any,
    owner_label: str,
    field_name: str,
) -> list[str]:
    patterns = _as_string_list(value)
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(
                f"{owner_label} has an invalid regex in {field_name}: {exc}"
            ) from exc
    return patterns


def _normalize_optional_scopes(
    value: Any,
    owner_label: str,
) -> list[str]:
    scopes = [entry.lower() for entry in _as_string_list(value)]
    invalid = [scope for scope in scopes if scope not in REGEX_RULE_SCOPES]
    if invalid:
        raise ConfigError(
            f"{owner_label} has unsupported scopes: {', '.join(invalid)}"
        )
    return scopes


def resolve_database_source(
    config: dict[str, Any],
    source_name: str,
    dsn_override: str | None = None,
) -> dict[str, Any]:
    for source in config["database"]["sources"]:
        if source["name"] == source_name:
            resolved = deepcopy(source)
            if dsn_override:
                resolved["dsn"] = dsn_override
            elif resolved.get("dsn_env"):
                env_value = os.getenv(resolved["dsn_env"])
                if not env_value:
                    raise ConfigError(
                        f"Environment variable '{resolved['dsn_env']}' is not set for database source '{source_name}'."
                    )
                resolved["dsn"] = env_value

            if not resolved.get("dsn"):
                raise ConfigError(
                    f"Database source '{source_name}' does not have a resolved DSN."
                )
            return resolved
    raise ConfigError(f"Database source '{source_name}' is not defined in the config.")


def _normalize_database_sources(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("database.sources must be a list.")

    normalized: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ConfigError("Each database source must be a mapping/object.")

        name = str(item.get("name", "")).strip()
        if not name:
            raise ConfigError("Each database source requires a non-empty name.")

        scan_mode = str(item.get("scan_mode", "schema_only")).strip().lower()
        if scan_mode not in {"schema_only", "sample_data"}:
            raise ConfigError(
                f"Unsupported database scan_mode '{scan_mode}' for source '{name}'."
            )

        normalized.append(
            {
                "name": name,
                "enabled": bool(item.get("enabled", True)),
                "dialect": str(item.get("dialect", "")).strip().lower(),
                "dsn": str(item.get("dsn", "")).strip(),
                "dsn_env": str(item.get("dsn_env", "")).strip(),
                "scan_mode": scan_mode,
                "include_schemas": [entry.lower() for entry in _as_string_list(item.get("include_schemas", []))],
                "exclude_schemas": [entry.lower() for entry in _as_string_list(item.get("exclude_schemas", []))],
                "include_tables": [entry.lower() for entry in _as_string_list(item.get("include_tables", []))],
                "exclude_tables": [entry.lower() for entry in _as_string_list(item.get("exclude_tables", []))],
                "include_columns": [entry.lower() for entry in _as_string_list(item.get("include_columns", []))],
                "exclude_columns": [entry.lower() for entry in _as_string_list(item.get("exclude_columns", []))],
                "sample_rows": int(item.get("sample_rows", 0)),
                "allow_sample_data": bool(item.get("allow_sample_data", False)),
                "read_only_required": bool(item.get("read_only_required", True)),
                "fail_if_not_read_only": bool(item.get("fail_if_not_read_only", True)),
                "connect_timeout_seconds": int(item.get("connect_timeout_seconds", 5)),
            }
        )

    return normalized
