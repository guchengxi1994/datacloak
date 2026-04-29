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


MATCH_SCOPES = {
    "path",
    "filename",
    "content",
    "file_content",
    "db_schema",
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
    targets = config.setdefault("targets", {})
    rules = config.setdefault("rules", {})
    report = config.setdefault("report", {})
    policies = config.setdefault("policies", {})

    targets["paths"] = _normalize_path_targets(targets.get("paths", []))
    targets["databases"] = _normalize_database_targets(targets.get("databases", []))

    rules["types"] = _normalize_rule_types(rules.get("types", {}))

    report["output_dir"] = str(report.get("output_dir", ".datacloak-output"))
    report["formats"] = _normalize_report_formats(report.get("formats", ["json", "markdown"]))
    report["include_snippets"] = bool(report.get("include_snippets", True))
    report["max_snippet_chars"] = int(report.get("max_snippet_chars", 160))
    report["write_effective_config"] = bool(report.get("write_effective_config", True))

    config["policies"] = _normalize_policies(policies)


def _as_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("Config list fields must be arrays/lists.")
    return [str(item) for item in value if str(item).strip()]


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


def _normalize_lower_list(value: Any) -> list[str]:
    return [item.lower() for item in _as_string_list(value)]


def _normalize_path_targets(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("targets.paths must be a list.")

    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(value, start=1):
        if not isinstance(item, dict):
            raise ConfigError("Each path target must be a mapping/object.")

        name = str(item.get("name", "")).strip() or f"path_target_{index}"
        normalized.append(
            {
                "name": name,
                "enabled": bool(item.get("enabled", True)),
                "include_paths": _as_string_list(item.get("include_paths", ["."])) or ["."],
                "exclude_paths": _as_string_list(item.get("exclude_paths", [])),
                "include_extensions": _normalize_suffixes(
                    _as_string_list(item.get("include_extensions", []))
                ),
                "include_file_patterns": [
                    entry.lower()
                    for entry in _as_string_list(item.get("include_file_patterns", []))
                ],
                "max_file_size_mb": int(item.get("max_file_size_mb", 20)),
                "follow_symlinks": bool(item.get("follow_symlinks", False)),
            }
        )
    return normalized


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


def _normalize_database_targets(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("targets.databases must be a list.")

    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(value, start=1):
        if not isinstance(item, dict):
            raise ConfigError("Each database target must be a mapping/object.")

        name = str(item.get("name", "")).strip() or f"database_target_{index}"
        scan_mode = str(item.get("scan_mode", "schema_only")).strip().lower()
        if scan_mode not in {"schema_only", "sample_data"}:
            raise ConfigError(
                f"Unsupported database scan_mode '{scan_mode}' for target '{name}'."
            )

        scope = item.get("scope", {}) or {}
        if not isinstance(scope, dict):
            raise ConfigError(f"targets.databases.{name}.scope must be a mapping/object.")

        safety = item.get("safety", {}) or {}
        if not isinstance(safety, dict):
            raise ConfigError(f"targets.databases.{name}.safety must be a mapping/object.")

        normalized.append(
            {
                "name": name,
                "enabled": bool(item.get("enabled", True)),
                "dialect": str(item.get("dialect", "")).strip().lower(),
                "dsn": str(item.get("dsn", "")).strip(),
                "dsn_env": str(item.get("dsn_env", "")).strip(),
                "scan_mode": scan_mode,
                "sample_rows": int(item.get("sample_rows", 0)),
                "allow_sample_data": bool(item.get("allow_sample_data", False)),
                "scope": {
                    "include_schemas": _normalize_lower_list(scope.get("include_schemas", [])),
                    "exclude_schemas": _normalize_lower_list(scope.get("exclude_schemas", [])),
                    "include_tables": _normalize_lower_list(scope.get("include_tables", [])),
                    "exclude_tables": _normalize_lower_list(scope.get("exclude_tables", [])),
                    "include_columns": _normalize_lower_list(scope.get("include_columns", [])),
                    "exclude_columns": _normalize_lower_list(scope.get("exclude_columns", [])),
                },
                "safety": {
                    "read_only_required": bool(safety.get("read_only_required", True)),
                    "fail_if_not_read_only": bool(safety.get("fail_if_not_read_only", True)),
                    "connect_timeout_seconds": int(safety.get("connect_timeout_seconds", 5)),
                },
            }
        )
    return normalized


def _normalize_rule_types(value: Any) -> dict[str, dict[str, Any]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError("rules.types must be a mapping/object.")

    normalized: dict[str, dict[str, Any]] = {}
    for finding_type, item in value.items():
        if not isinstance(item, dict):
            raise ConfigError(f"rules.types.{finding_type} must be a mapping/object.")

        custom_rules = item.get("custom_rules", {}) or {}
        if not isinstance(custom_rules, dict):
            raise ConfigError(
                f"rules.types.{finding_type}.custom_rules must be a mapping/object."
            )

        result = item.get("result", {}) or {}
        if not isinstance(result, dict):
            raise ConfigError(f"rules.types.{finding_type}.result must be a mapping/object.")

        normalized[str(finding_type).strip().lower()] = {
            "name": str(finding_type).strip().lower(),
            "enabled": bool(item.get("enabled", True)),
            "custom_rules": {
                "key_patterns": _normalize_lower_list(custom_rules.get("key_patterns", [])),
                "value_patterns": _normalize_regex_pattern_list(
                    custom_rules.get("value_patterns", []),
                    owner_label=f"type '{finding_type}'",
                    field_name="value_patterns",
                ),
                "path_patterns": _normalize_lower_list(custom_rules.get("path_patterns", [])),
                "filename_patterns": _normalize_lower_list(
                    custom_rules.get("filename_patterns", [])
                ),
                "content_patterns": _normalize_lower_list(
                    custom_rules.get("content_patterns", [])
                ),
                "ignore_values": _normalize_lower_list(custom_rules.get("ignore_values", [])),
                "validators": _normalize_lower_list(custom_rules.get("validators", [])),
                "validator_options": _normalize_validator_options(
                    custom_rules.get("validator_options", {}),
                    owner_label=f"type '{finding_type}'",
                ),
                "scopes": _normalize_optional_scopes(
                    custom_rules.get("scopes", ["content"]),
                    owner_label=f"type '{finding_type}'",
                )
                or ["content"],
                "resource_types": _normalize_lower_list(
                    custom_rules.get("resource_types", [])
                ),
                "target_names": _normalize_lower_list(custom_rules.get("target_names", [])),
                "min_entropy": _normalize_optional_float(
                    custom_rules.get("min_entropy"),
                    field_label=f"type '{finding_type}'.custom_rules.min_entropy",
                ),
                "min_length": _normalize_optional_int(
                    custom_rules.get("min_length"),
                    field_label=f"type '{finding_type}'.custom_rules.min_length",
                ),
            },
            "result": {
                "category": str(result.get("category", finding_type)).strip().lower(),
                "severity": _normalize_severity(result.get("severity", "medium")),
                "confidence": _normalize_confidence(
                    result.get("confidence", 0.9),
                    owner_label=f"type '{finding_type}'",
                ),
                "reason": str(result.get("reason", "")).strip(),
                "suggestion": str(result.get("suggestion", "")).strip(),
                "mask_match": bool(result.get("mask_match", True)),
            },
        }
    return normalized


def _normalize_confidence(value: Any, owner_label: str) -> float:
    try:
        confidence = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(
            f"{owner_label} has an invalid confidence value: {value}"
        ) from exc

    if not 0.0 <= confidence <= 1.0:
        raise ConfigError(f"{owner_label} confidence must be between 0.0 and 1.0.")
    return confidence


def _normalize_optional_int(value: Any, field_label: str) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{field_label} must be an integer.") from exc


def _normalize_optional_float(value: Any, field_label: str) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{field_label} must be a number.") from exc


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
    invalid = [scope for scope in scopes if scope not in MATCH_SCOPES]
    if invalid:
        raise ConfigError(
            f"{owner_label} has unsupported scopes: {', '.join(invalid)}"
        )
    return scopes


def _normalize_validator_options(
    value: Any,
    owner_label: str,
) -> dict[str, dict[str, Any]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{owner_label}.validator_options must be a mapping/object.")

    normalized: dict[str, dict[str, Any]] = {}
    for validator_name, options in value.items():
        if options is None:
            normalized[str(validator_name).strip().lower()] = {}
            continue
        if not isinstance(options, dict):
            raise ConfigError(
                f"{owner_label}.validator_options.{validator_name} must be a mapping/object."
            )
        normalized[str(validator_name).strip().lower()] = deepcopy(options)
    return normalized


def _normalize_policies(value: Any) -> dict[str, list[dict[str, Any]]]:
    if value is None:
        return {
            "allow": [],
            "overrides": [],
        }
    if not isinstance(value, dict):
        raise ConfigError("policies must be a mapping/object.")

    return {
        "allow": _normalize_policy_list(value.get("allow", []), policy_kind="allow"),
        "overrides": _normalize_override_list(value.get("overrides", [])),
    }


def _normalize_policy_list(value: Any, policy_kind: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"policies.{policy_kind} must be a list.")

    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(value, start=1):
        if not isinstance(item, dict):
            raise ConfigError(f"Each entry in policies.{policy_kind} must be a mapping/object.")

        name = str(item.get("name", "")).strip() or f"{policy_kind}_{index}"
        normalized.append(
            {
                "name": name,
                "enabled": bool(item.get("enabled", True)),
                "types": _normalize_lower_list(item.get("types", [])),
                "categories": _normalize_lower_list(item.get("categories", [])),
                "target_names": _normalize_lower_list(item.get("target_names", [])),
                "resource_types": _normalize_lower_list(item.get("resource_types", [])),
                "path_patterns": _normalize_lower_list(item.get("path_patterns", [])),
                "key_paths": _normalize_lower_list(item.get("key_paths", [])),
                "scopes": _normalize_optional_scopes(
                    item.get("scopes", []),
                    owner_label=f"policy '{name}'",
                ),
                "match_patterns": _normalize_regex_pattern_list(
                    item.get("match_patterns", []),
                    owner_label=f"policy '{name}'",
                    field_name="match_patterns",
                ),
            }
        )
    return normalized


def _normalize_override_list(value: Any) -> list[dict[str, Any]]:
    normalized = _normalize_policy_list(value, policy_kind="overrides")
    for item in normalized:
        item["action"] = "ignore"
        item["severity"] = None
        item["reason"] = ""
        item["suggestion"] = ""

    raw_items = value or []
    for normalized_item, raw_item in zip(normalized, raw_items):
        action = str(raw_item.get("action", "")).strip().lower()
        if action not in POLICY_ACTIONS:
            raise ConfigError(
                f"Override policy '{normalized_item['name']}' must declare a valid action: {', '.join(sorted(POLICY_ACTIONS))}"
            )
        normalized_item["action"] = action
        normalized_item["severity"] = (
            _normalize_severity(raw_item["severity"])
            if raw_item.get("severity") is not None
            else None
        )
        normalized_item["reason"] = str(raw_item.get("reason", "")).strip()
        normalized_item["suggestion"] = str(raw_item.get("suggestion", "")).strip()
    return normalized


def resolve_database_target(
    config: dict[str, Any],
    target_name: str,
    dsn_override: str | None = None,
) -> dict[str, Any]:
    for target in config["targets"]["databases"]:
        if target["name"] == target_name:
            resolved = deepcopy(target)
            if dsn_override:
                resolved["dsn"] = dsn_override
            elif resolved.get("dsn_env"):
                env_value = os.getenv(resolved["dsn_env"])
                if not env_value:
                    raise ConfigError(
                        f"Environment variable '{resolved['dsn_env']}' is not set for database target '{target_name}'."
                    )
                resolved["dsn"] = env_value

            if not resolved.get("dsn"):
                raise ConfigError(
                    f"Database target '{target_name}' does not have a resolved DSN."
                )
            return resolved
    raise ConfigError(f"Database target '{target_name}' is not defined in the config.")
