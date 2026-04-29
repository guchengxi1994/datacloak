from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, replace
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from .discovery import DiscoveredFile
from .models import ContentChunk, Evidence, FileReport, Finding, SEVERITY_SCORES


GENERIC_KEY_VALUE_RE = re.compile(
    r"^\s*(?:export\s+)?[\"']?(?P<key>[A-Za-z0-9_.-]+)[\"']?\s*[:=]\s*(?P<value>.+?)\s*$"
)
CAMEL_CASE_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
KEY_INDEX_RE = re.compile(r"\[\d+\]")
KEY_PATH_SEGMENT_RE = re.compile(r"[.\[\]]+")
KEY_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
VALIDATOR_WEAK_PASSWORD = "weak_password"
VALIDATOR_SECRET_TOKEN = "secret_token"

SEVERITY_LEVELS = ("low", "medium", "high", "critical")
WEAK_PASSWORD_VALUES = {
    "123456",
    "12345678",
    "123456789",
    "admin",
    "admin123",
    "changeme",
    "default",
    "password",
    "password123",
    "qwerty",
    "secret",
    "test",
    "welcome",
}
WEAK_SEQUENCE_SAMPLES = (
    "0123456789",
    "9876543210",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "lkjhgfdsa",
    "zxcvbnm",
    "mnbvcxz",
)
USER_CONTEXT_KEYWORDS = {
    "user",
    "username",
    "login",
    "account",
    "email",
    "mail",
    "mobile",
    "phone",
    "name",
}


class _SafeFormatDict(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


@dataclass(slots=True)
class _FindingCandidate:
    finding_type: str
    category: str
    severity: str
    confidence: float
    matched_text_raw: str
    reason: str
    suggestion: str
    evidence: Evidence
    match_scope: str
    mask_match: bool = True
    validator_reason: str | None = None


@dataclass(slots=True)
class _ChunkContext:
    chunk: ContentChunk | None
    text: str
    preview: str
    location: str
    match_scope: str
    evidence_fields: dict[str, Any]
    key_name: str | None = None
    key_path: str | None = None
    raw_value: str | None = None
    lower_text: str = ""
    is_key_value: bool = False


@dataclass(slots=True)
class _ValidatorResult:
    matched: bool
    reason: str | None = None


def build_file_report(
    discovered_file: DiscoveredFile,
    chunks: list[ContentChunk],
    warnings: list[str],
    config: dict[str, Any],
    source_name: str = "default",
) -> FileReport | None:
    return build_resource_report(
        resource_path=discovered_file.display_path,
        resource_type=discovered_file.file_type,
        chunks=chunks,
        warnings=warnings,
        config=config,
        display_name=Path(discovered_file.display_path).name,
        scan_context={
            "scan_kind": "path",
            "source_name": source_name,
        },
    )


def build_resource_report(
    resource_path: str,
    resource_type: str,
    chunks: list[ContentChunk],
    warnings: list[str],
    config: dict[str, Any],
    display_name: str | None = None,
    scan_context: dict[str, Any] | None = None,
) -> FileReport | None:
    context = _normalize_scan_context(
        scan_context=scan_context,
        resource_path=resource_path,
        resource_type=resource_type,
        display_name=display_name,
    )
    candidates = _detect_candidates(
        chunks=chunks,
        config=config,
        context=context,
    )
    candidates = _apply_finding_policies(
        candidates=candidates,
        config=config,
        context=context,
    )
    findings = [_candidate_to_finding(candidate) for candidate in candidates]
    if not findings:
        return None

    risk_score = sum(SEVERITY_SCORES[item.severity] for item in findings)
    risk_level = max(findings, key=lambda item: SEVERITY_SCORES[item.severity]).severity
    return FileReport(
        path=resource_path,
        file_type=resource_type,
        risk_score=risk_score,
        risk_level=risk_level,
        findings=findings,
        warnings=warnings,
    )


def _detect_candidates(
    chunks: list[ContentChunk],
    config: dict[str, Any],
    context: dict[str, str],
) -> list[_FindingCandidate]:
    candidates: list[_FindingCandidate] = []
    seen: set[tuple[str, str, str]] = set()
    preview_limit = int(config["report"]["max_snippet_chars"])
    structured_key_lines = {
        chunk.line
        for chunk in chunks
        if chunk.key_path and chunk.line is not None
    }

    def add_candidate(candidate: _FindingCandidate) -> None:
        signature = (
            candidate.finding_type,
            candidate.evidence.location,
            candidate.evidence.key_path or "",
            candidate.matched_text_raw,
        )
        if signature not in seen:
            seen.add(signature)
            candidates.append(candidate)

    for finding_type, type_config in config["rules"]["types"].items():
        if not type_config["enabled"]:
            continue
        if not _type_applies_to_target(type_config, context):
            continue

        custom_rules = type_config["custom_rules"]
        result = type_config["result"]

        _maybe_add_context_candidate(
            add_candidate=add_candidate,
            finding_type=finding_type,
            type_config=type_config,
            text=context["resource_path"],
            location="path",
            preview=context["resource_path"],
            match_scope="path",
            evidence_fields={},
            context=context,
        )

        if context["scan_kind"] == "path":
            _maybe_add_context_candidate(
                add_candidate=add_candidate,
                finding_type=finding_type,
                type_config=type_config,
                text=context["display_name"],
                location="filename",
                preview=context["display_name"],
                match_scope="filename",
                evidence_fields={},
                context=context,
            )

        chunk_contexts = _chunk_contexts(
            chunks=chunks,
            preview_limit=preview_limit,
            scan_kind=context["scan_kind"],
            structured_key_lines=structured_key_lines,
        )
        for chunk_context in chunk_contexts:
            if not _scope_matches(custom_rules["scopes"], chunk_context.match_scope):
                continue
            _maybe_add_chunk_candidate(
                add_candidate=add_candidate,
                finding_type=finding_type,
                type_config=type_config,
                chunk_context=chunk_context,
                context=context,
                all_chunk_contexts=chunk_contexts,
            )

    return candidates


def _chunk_contexts(
    chunks: list[ContentChunk],
    preview_limit: int,
    scan_kind: str,
    structured_key_lines: set[int],
) -> list[_ChunkContext]:
    contexts: list[_ChunkContext] = []
    content_scope = _content_scope_for_scan(scan_kind)

    for chunk in chunks:
        preview = _safe_preview(chunk.text, preview_limit)
        location = _format_location(chunk)
        evidence_fields = {
            "line": chunk.line,
            "page": chunk.page,
            "block": chunk.block,
            "key_path": chunk.key_path,
        }

        if chunk.key_path:
            leaf_key_name = _leaf_key_name(chunk.key_path)
            contexts.append(
                _ChunkContext(
                    chunk=chunk,
                    text=chunk.text,
                    preview=preview,
                    location=location,
                    match_scope=content_scope,
                    evidence_fields=evidence_fields,
                    key_name=leaf_key_name,
                    key_path=chunk.key_path,
                    raw_value=_extract_structured_value(chunk.text),
                    lower_text=chunk.text.lower(),
                    is_key_value=True,
                )
            )
            continue

        line_match = GENERIC_KEY_VALUE_RE.match(chunk.text)
        skip_line_key_match = (
            chunk.key_path is not None
            or (
                chunk.source_kind == "line"
                and chunk.line is not None
                and chunk.line in structured_key_lines
            )
        )
        if line_match and not skip_line_key_match:
            contexts.append(
                _ChunkContext(
                    chunk=chunk,
                    text=chunk.text,
                    preview=preview,
                    location=location,
                    match_scope=content_scope,
                    evidence_fields=evidence_fields,
                    key_name=line_match.group("key"),
                    key_path=None,
                    raw_value=line_match.group("value"),
                    lower_text=chunk.text.lower(),
                    is_key_value=True,
                )
            )
            continue

        contexts.append(
            _ChunkContext(
                chunk=chunk,
                text=chunk.text,
                preview=preview,
                location=location,
                match_scope=content_scope,
                evidence_fields=evidence_fields,
                lower_text=chunk.text.lower(),
            )
        )

    return contexts


def _type_applies_to_target(type_config: dict[str, Any], context: dict[str, str]) -> bool:
    custom_rules = _normalized_custom_rules(type_config["custom_rules"])
    resource_types = custom_rules["resource_types"]
    if resource_types and context["resource_type"] not in resource_types:
        return False

    target_names = custom_rules["target_names"]
    if target_names and context["source_name"] not in target_names:
        return False
    return True


def _maybe_add_context_candidate(
    add_candidate: Any,
    finding_type: str,
    type_config: dict[str, Any],
    text: str,
    location: str,
    preview: str,
    match_scope: str,
    evidence_fields: dict[str, Any],
    context: dict[str, str],
) -> None:
    custom_rules = _normalized_custom_rules(type_config["custom_rules"])
    if not _scope_matches(custom_rules["scopes"], match_scope):
        return

    if not _context_text_matches(custom_rules, text, match_scope):
        return

    matched_text = text
    add_candidate(
        _build_candidate(
            finding_type=finding_type,
            matched_text_raw=matched_text,
            type_config=type_config,
            location=location,
            preview=preview,
            evidence_fields=evidence_fields,
            match_scope=match_scope,
            context=context,
        )
    )


def _maybe_add_chunk_candidate(
    add_candidate: Any,
    finding_type: str,
    type_config: dict[str, Any],
    chunk_context: _ChunkContext,
    context: dict[str, str],
    all_chunk_contexts: list[_ChunkContext],
) -> None:
    custom_rules = _normalized_custom_rules(type_config["custom_rules"])

    if chunk_context.raw_value and _ignored_value(chunk_context.raw_value, custom_rules["ignore_values"]):
        return

    validator_result = _matches_validators(
        chunk_context,
        custom_rules["validators"],
        custom_rules["validator_options"],
        all_chunk_contexts=all_chunk_contexts,
    )
    if not _chunk_matches_type(chunk_context, custom_rules, validator_result):
        return

    matched_text = chunk_context.raw_value or chunk_context.text
    add_candidate(
        _build_candidate(
            finding_type=finding_type,
            matched_text_raw=matched_text,
            type_config=type_config,
            location=chunk_context.location,
            preview=chunk_context.preview,
            evidence_fields=chunk_context.evidence_fields,
            match_scope=chunk_context.match_scope,
            context=context,
            validator_reason=validator_result.reason if validator_result else None,
        )
    )


def _chunk_matches_type(
    chunk_context: _ChunkContext,
    custom_rules: dict[str, Any],
    validator_result: _ValidatorResult | None,
) -> bool:
    key_match = _matches_key_patterns(chunk_context, custom_rules["key_patterns"])
    value_match = _matches_value_patterns(chunk_context, custom_rules["value_patterns"])
    content_match = _matches_content_patterns(chunk_context, custom_rules["content_patterns"])
    entropy_match = _matches_entropy_rule(
        chunk_context,
        min_entropy=custom_rules["min_entropy"],
        min_length=custom_rules["min_length"],
    )
    validator_match = validator_result.matched if validator_result is not None else None

    has_context_gate = any(
        [
            bool(custom_rules["key_patterns"]),
            bool(custom_rules["content_patterns"]),
        ]
    )
    has_value_gate = any(
        [
            bool(custom_rules["value_patterns"]),
            custom_rules["min_entropy"] is not None,
        ]
    )

    if has_context_gate and not any(match is True for match in (key_match, content_match)):
        return False
    if has_value_gate and not any(match is True for match in (value_match, entropy_match)):
        return False

    active_checks = [
        check
        for check in (key_match, value_match, content_match, entropy_match, validator_match)
        if check is not None
    ]
    return any(active_checks)


def _context_text_matches(custom_rules: dict[str, Any], text: str, match_scope: str) -> bool:
    lowered = text.lower()
    if match_scope == "path":
        return any(fnmatch(lowered, pattern) for pattern in custom_rules["path_patterns"])
    if match_scope == "filename":
        return any(fnmatch(lowered, pattern) for pattern in custom_rules["filename_patterns"])
    return False


def _matches_key_patterns(
    chunk_context: _ChunkContext,
    patterns: list[str],
) -> bool | None:
    if not patterns:
        return None
    if not chunk_context.key_name:
        return False
    return any(
        _matches_key_pattern(pattern, chunk_context.key_name, chunk_context.key_path)
        for pattern in patterns
    )


def _matches_value_patterns(
    chunk_context: _ChunkContext,
    patterns: list[str],
) -> bool | None:
    if not patterns:
        return None
    candidate_text = chunk_context.raw_value or chunk_context.text
    return any(re.search(pattern, candidate_text) for pattern in patterns)


def _matches_content_patterns(
    chunk_context: _ChunkContext,
    patterns: list[str],
) -> bool | None:
    if not patterns:
        return None
    return any(pattern in chunk_context.lower_text for pattern in patterns)


def _matches_entropy_rule(
    chunk_context: _ChunkContext,
    min_entropy: float | None,
    min_length: int | None,
) -> bool | None:
    if min_entropy is None:
        return None

    candidate_text = chunk_context.raw_value or chunk_context.text
    target_min_length = min_length or 20
    for token in _candidate_tokens(candidate_text, target_min_length):
        if _looks_like_secret_token(token) and _shannon_entropy(token) >= min_entropy:
            return True
    return False


def _matches_validators(
    chunk_context: _ChunkContext,
    validators: list[str],
    validator_options: dict[str, dict[str, Any]],
    all_chunk_contexts: list[_ChunkContext],
) -> _ValidatorResult | None:
    if not validators:
        return None

    candidate_value = (chunk_context.raw_value or chunk_context.text).strip().strip("\"'")
    for validator in validators:
        options = validator_options.get(validator, {})
        if validator == VALIDATOR_WEAK_PASSWORD:
            return _check_weak_password(
                candidate_value,
                chunk_context=chunk_context,
                all_chunk_contexts=all_chunk_contexts,
                options=options,
            )
        if validator == VALIDATOR_SECRET_TOKEN:
            return _ValidatorResult(
                matched=_looks_like_secret_token(candidate_value),
                reason="Value has token-like structure." if _looks_like_secret_token(candidate_value) else None,
            )
    return _ValidatorResult(matched=False)


def _ignored_value(value: str, patterns: list[str]) -> bool:
    lowered = value.strip().strip("\"'").lower()
    for pattern in patterns:
        if _is_pure_wildcard_pattern(pattern):
            if lowered == pattern:
                return True
        elif _is_glob_pattern(pattern):
            if fnmatch(lowered, pattern):
                return True
        elif lowered == pattern:
            return True
    return False


def _matches_key_pattern(
    pattern: str,
    key_name: str,
    key_path: str | None = None,
) -> bool:
    normalized_pattern = pattern.strip().lower()
    if not normalized_pattern:
        return False

    exact_candidates = _key_exact_candidates(key_name=key_name, key_path=key_path)
    if _is_glob_pattern(normalized_pattern):
        return any(fnmatch(candidate, normalized_pattern) for candidate in exact_candidates)
    if normalized_pattern in exact_candidates:
        return True
    return normalized_pattern in _key_tail_tokens(key_name=key_name, key_path=key_path)


def _build_candidate(
    finding_type: str,
    matched_text_raw: str,
    type_config: dict[str, Any],
    location: str,
    preview: str,
    evidence_fields: dict[str, Any],
    match_scope: str,
    context: dict[str, str],
    validator_reason: str | None = None,
) -> _FindingCandidate:
    result = _normalized_result(type_config["result"], finding_type)
    masked_match = _mask_text(matched_text_raw)
    reason = result["reason"] or f"Type '{finding_type}' matched possible sensitive content at {location}."
    suggestion = result["suggestion"] or "Inspect the matched value and replace, redact, or move it when necessary."
    reason = _render_result_message(reason, finding_type, result, context, location, match_scope, masked_match)
    suggestion = _render_result_message(suggestion, finding_type, result, context, location, match_scope, masked_match)
    return _FindingCandidate(
        finding_type=finding_type,
        category=result["category"],
        severity=result["severity"],
        confidence=result["confidence"],
        matched_text_raw=matched_text_raw,
        reason=reason,
        suggestion=suggestion,
        evidence=Evidence(
            location=location,
            preview=preview,
            **evidence_fields,
        ),
        match_scope=match_scope,
        mask_match=result["mask_match"],
        validator_reason=validator_reason,
    )


def _apply_finding_policies(
    candidates: list[_FindingCandidate],
    config: dict[str, Any],
    context: dict[str, str],
) -> list[_FindingCandidate]:
    allow_policies = config.get("policies", {}).get("allow", [])
    override_policies = config.get("policies", {}).get("overrides", [])
    result: list[_FindingCandidate] = []

    for candidate in candidates:
        if _matches_any_policy(allow_policies, candidate, context):
            continue

        current = candidate
        for override in override_policies:
            if not _policy_matches(override, current, context):
                continue
            current = _apply_override(current, override, context)
            if current is None:
                break

        if current is not None:
            result.append(current)

    return result


def _matches_any_policy(
    policies: list[dict[str, Any]],
    candidate: _FindingCandidate,
    context: dict[str, str],
) -> bool:
    return any(_policy_matches(policy, candidate, context) for policy in policies)


def _policy_matches(
    policy: dict[str, Any],
    candidate: _FindingCandidate,
    context: dict[str, str],
) -> bool:
    if not policy.get("enabled", True):
        return False
    if policy.get("types") and candidate.finding_type.lower() not in policy["types"]:
        return False
    if policy.get("categories") and candidate.category.lower() not in policy["categories"]:
        return False
    if policy.get("target_names") and context["source_name"] not in policy["target_names"]:
        return False
    if policy.get("resource_types") and context["resource_type"] not in policy["resource_types"]:
        return False
    if policy.get("path_patterns"):
        lowered_path = context["resource_path"].lower()
        if not any(fnmatch(lowered_path, pattern) for pattern in policy["path_patterns"]):
            return False
    if policy.get("key_paths"):
        key_path = (candidate.evidence.key_path or "").lower()
        if not key_path:
            return False
        if not any(fnmatch(key_path, pattern) for pattern in policy["key_paths"]):
            return False
    if policy.get("scopes") and not _scope_matches(policy["scopes"], candidate.match_scope):
        return False
    if policy.get("match_patterns"):
        if not any(re.search(pattern, candidate.matched_text_raw) for pattern in policy["match_patterns"]):
            return False
    return True


def _apply_override(
    candidate: _FindingCandidate,
    override: dict[str, Any],
    context: dict[str, str],
) -> _FindingCandidate | None:
    action = override["action"]
    if action == "ignore":
        return None

    updated = replace(candidate)
    if action == "downgrade":
        updated.severity = _shift_severity(updated.severity, -1)
    elif action == "upgrade":
        updated.severity = _shift_severity(updated.severity, 1)
    elif action == "replace_severity" and override.get("severity"):
        updated.severity = override["severity"]

    if override.get("reason"):
        updated.reason = _render_override_message(
            template=override["reason"],
            candidate=updated,
            context=context,
        )
    if override.get("suggestion"):
        updated.suggestion = _render_override_message(
            template=override["suggestion"],
            candidate=updated,
            context=context,
        )
    return updated


def _candidate_to_finding(candidate: _FindingCandidate) -> Finding:
    matched_text = (
        _mask_text(candidate.matched_text_raw)
        if candidate.mask_match
        else candidate.matched_text_raw
    )
    return Finding(
        finding_type=candidate.finding_type,
        category=candidate.category,
        severity=candidate.severity,
        confidence=candidate.confidence,
        matched_text=matched_text,
        reason=_compose_reason(candidate),
        suggestion=candidate.suggestion,
        evidence=candidate.evidence,
    )


def _normalize_scan_context(
    scan_context: dict[str, Any] | None,
    resource_path: str,
    resource_type: str,
    display_name: str | None,
) -> dict[str, str]:
    context = dict(scan_context or {})
    return {
        "scan_kind": str(context.get("scan_kind", "path")).strip().lower(),
        "source_name": str(context.get("source_name", "default")).strip().lower() or "default",
        "resource_path": resource_path,
        "resource_type": resource_type.strip().lower(),
        "display_name": (display_name or Path(resource_path).name).strip(),
    }


def _scope_matches(scopes: list[str], candidate_scope: str) -> bool:
    if candidate_scope in scopes:
        return True
    return "content" in scopes and candidate_scope in {"file_content", "db_schema"}


def _normalized_custom_rules(custom_rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "key_patterns": list(custom_rules.get("key_patterns", [])),
        "value_patterns": list(custom_rules.get("value_patterns", [])),
        "path_patterns": list(custom_rules.get("path_patterns", [])),
        "filename_patterns": list(custom_rules.get("filename_patterns", [])),
        "content_patterns": list(custom_rules.get("content_patterns", [])),
        "ignore_values": [item.lower() for item in custom_rules.get("ignore_values", [])],
        "validators": list(custom_rules.get("validators", [])),
        "validator_options": dict(custom_rules.get("validator_options", {})),
        "scopes": list(custom_rules.get("scopes", ["content"])) or ["content"],
        "resource_types": [item.lower() for item in custom_rules.get("resource_types", [])],
        "target_names": [item.lower() for item in custom_rules.get("target_names", [])],
        "min_entropy": custom_rules.get("min_entropy"),
        "min_length": custom_rules.get("min_length"),
    }


def _normalized_result(result: dict[str, Any], finding_type: str) -> dict[str, Any]:
    return {
        "category": str(result.get("category", finding_type)).strip().lower(),
        "severity": str(result.get("severity", "medium")).strip().lower(),
        "confidence": float(result.get("confidence", 0.9)),
        "reason": str(result.get("reason", "")).strip(),
        "suggestion": str(result.get("suggestion", "")).strip(),
        "mask_match": bool(result.get("mask_match", True)),
    }


def _content_scope_for_scan(scan_kind: str) -> str:
    return "db_schema" if scan_kind == "database" else "file_content"


def _render_result_message(
    template: str,
    finding_type: str,
    result: dict[str, Any],
    context: dict[str, str],
    location: str,
    scope: str,
    matched_text: str,
) -> str:
    values = _SafeFormatDict(
        finding_type=finding_type,
        category=result["category"],
        severity=result["severity"],
        match=matched_text,
        location=location,
        scope=scope,
        path=context["resource_path"],
        resource_path=context["resource_path"],
        resource_type=context["resource_type"],
        source_name=context["source_name"],
        display_name=context["display_name"],
    )
    return template.format_map(values)


def _render_override_message(
    template: str,
    candidate: _FindingCandidate,
    context: dict[str, str],
) -> str:
    values = _SafeFormatDict(
        finding_type=candidate.finding_type,
        category=candidate.category,
        severity=candidate.severity,
        match=_mask_text(candidate.matched_text_raw),
        location=candidate.evidence.location,
        scope=candidate.match_scope,
        path=context["resource_path"],
        resource_path=context["resource_path"],
        resource_type=context["resource_type"],
        source_name=context["source_name"],
        display_name=context["display_name"],
        key_path=candidate.evidence.key_path or "",
    )
    return template.format_map(values)


def _shift_severity(severity: str, step: int) -> str:
    index = SEVERITY_LEVELS.index(severity)
    next_index = max(0, min(len(SEVERITY_LEVELS) - 1, index + step))
    return SEVERITY_LEVELS[next_index]


def _candidate_tokens(text: str, min_length: int) -> list[str]:
    token_re = re.compile(rf"[A-Za-z0-9_/\-+=]{{{min_length},}}")
    return token_re.findall(text)


def _key_exact_candidates(
    key_name: str,
    key_path: str | None,
) -> set[str]:
    candidates: set[str] = set()
    for value in (
        key_name,
        key_path or "",
        _strip_key_indices(key_path or ""),
        _replace_key_indices_with_wildcard(key_path or ""),
    ):
        normalized = value.strip().lower()
        if not normalized:
            continue
        candidates.add(normalized)
        candidates.update(_key_segments(normalized))
    return candidates


def _strip_key_indices(text: str) -> str:
    return KEY_INDEX_RE.sub("", text).replace("..", ".")


def _replace_key_indices_with_wildcard(text: str) -> str:
    return KEY_INDEX_RE.sub(".*", text).replace("..", ".")


def _key_segments(text: str) -> set[str]:
    return {segment for segment in KEY_PATH_SEGMENT_RE.split(text) if segment}


def _key_tail_tokens(
    key_name: str,
    key_path: str | None,
) -> set[str]:
    values = [key_name]
    if key_path:
        values.append(_leaf_key_name(key_path))

    tail_tokens: set[str] = set()
    for value in values:
        ordered_tokens = _ordered_key_tokens(value)
        if ordered_tokens:
            tail_tokens.add(ordered_tokens[-1])
    return tail_tokens


def _ordered_key_tokens(text: str) -> list[str]:
    prepared = CAMEL_CASE_BOUNDARY_RE.sub("_", text)
    prepared = KEY_INDEX_RE.sub("_", prepared).replace(".", "_").replace("-", "_")
    return [
        token.lower()
        for token in KEY_TOKEN_RE.findall(prepared)
        if token and not token.isdigit()
    ]


def _leaf_key_name(key_path: str) -> str:
    indexless_path = _strip_key_indices(key_path)
    if "." in indexless_path:
        return indexless_path.rsplit(".", 1)[-1]
    return indexless_path


def _is_glob_pattern(pattern: str) -> bool:
    return "*" in pattern or "?" in pattern


def _is_pure_wildcard_pattern(pattern: str) -> bool:
    return bool(pattern) and all(character in {"*", "?"} for character in pattern)


def _extract_structured_value(text: str) -> str:
    match = GENERIC_KEY_VALUE_RE.match(text)
    if match:
        return match.group("value")
    if "=" in text:
        return text.split("=", 1)[1].strip()
    if ":" in text:
        return text.split(":", 1)[1].strip()
    return text


def _check_weak_password(
    value: str,
    chunk_context: _ChunkContext,
    all_chunk_contexts: list[_ChunkContext],
    options: dict[str, Any],
) -> _ValidatorResult:
    normalized = value.strip().strip("\"'").lower()
    if not normalized:
        return _ValidatorResult(matched=False)

    dictionary = {
        item.lower()
        for item in options.get("dictionary", WEAK_PASSWORD_VALUES)
        if str(item).strip()
    }
    if normalized in dictionary:
        return _ValidatorResult(matched=True, reason="Password matches a common weak-password dictionary entry.")

    min_length = int(options.get("min_length", 8))
    if len(normalized) < min_length:
        return _ValidatorResult(matched=True, reason=f"Password length is below the minimum threshold ({min_length}).")

    if normalized.isdigit():
        return _ValidatorResult(matched=True, reason="Password is numeric-only.")

    if re.fullmatch(r"(.)\1{5,}", normalized):
        return _ValidatorResult(matched=True, reason="Password repeats the same character too many times.")

    if _contains_weak_sequence(normalized):
        return _ValidatorResult(matched=True, reason="Password contains a simple sequential or keyboard pattern.")

    if _contains_user_context(normalized, chunk_context, all_chunk_contexts):
        return _ValidatorResult(matched=True, reason="Password contains user-related context from nearby fields.")

    entropy_threshold = float(options.get("min_entropy", 40.0))
    if _password_entropy_bits(normalized) < entropy_threshold:
        return _ValidatorResult(matched=True, reason=f"Password entropy is below the threshold ({entropy_threshold:g}).")

    return _ValidatorResult(matched=False)


def _contains_weak_sequence(value: str) -> bool:
    if len(value) < 4:
        return False
    for sample in WEAK_SEQUENCE_SAMPLES:
        if value in sample:
            return True
    return False


def _contains_user_context(
    password: str,
    chunk_context: _ChunkContext,
    all_chunk_contexts: list[_ChunkContext],
) -> bool:
    for context_value in _collect_user_context_values(chunk_context, all_chunk_contexts):
        if len(context_value) < 3:
            continue
        if context_value in password:
            return True
    return False


def _collect_user_context_values(
    chunk_context: _ChunkContext,
    all_chunk_contexts: list[_ChunkContext],
) -> set[str]:
    values: set[str] = set()
    for candidate in all_chunk_contexts:
        key_name = (candidate.key_name or "").strip().lower()
        key_path = (candidate.key_path or "").strip().lower()
        if not key_name and not key_path:
            continue
        if not any(keyword in key_name or keyword in key_path for keyword in USER_CONTEXT_KEYWORDS):
            continue
        raw_value = (candidate.raw_value or "").strip().strip("\"'").lower()
        if not raw_value:
            continue
        values.add(raw_value)
        if "@" in raw_value:
            values.add(raw_value.split("@", 1)[0])
        values.update(re.findall(r"[a-z0-9_]+", raw_value))
    return values


def _password_entropy_bits(password: str) -> float:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 32
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def _compose_reason(candidate: _FindingCandidate) -> str:
    if candidate.validator_reason:
        return f"{candidate.reason} {candidate.validator_reason}"
    return candidate.reason


def _is_weak_password(value: str) -> bool:
    normalized = value.strip().strip("\"'").lower()
    if not normalized:
        return False
    if normalized in WEAK_PASSWORD_VALUES:
        return True
    if len(normalized) < 8:
        return True
    if re.fullmatch(r"(.)\1{5,}", normalized):
        return True
    if normalized.isdigit() and len(normalized) <= 10:
        return True
    if _contains_weak_sequence(normalized):
        return True
    return False


def _looks_like_secret_token(token: str) -> bool:
    if len(set(token)) < 6:
        return False
    if not any(character.isalpha() for character in token):
        return False
    if not any(character.isdigit() for character in token):
        return False
    return True


def _shannon_entropy(token: str) -> float:
    counter = Counter(token)
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in counter.values())


def _mask_text(text: str) -> str:
    normalized = text.strip().strip("\"'")
    if len(normalized) <= 8:
        return "*" * len(normalized)
    return f"{normalized[:4]}***{normalized[-4:]}"


def _mask_value_from_text(text: str) -> str:
    match = GENERIC_KEY_VALUE_RE.match(text)
    if not match:
        return _safe_preview(text, 80)
    return f"{match.group('key')}={_mask_text(match.group('value'))}"


def _safe_preview(text: str, max_chars: int) -> str:
    normalized = " ".join(text.strip().split())
    if not normalized:
        return ""
    if GENERIC_KEY_VALUE_RE.match(normalized):
        return _mask_value_from_text(normalized)
    if len(normalized) <= max_chars:
        return normalized
    return f"{normalized[: max_chars - 3]}..."


def _format_location(chunk: ContentChunk) -> str:
    parts: list[str] = []
    if chunk.page is not None:
        parts.append(f"page {chunk.page}")
    if chunk.line is not None:
        parts.append(f"line {chunk.line}")
    if chunk.block:
        parts.append(chunk.block)
    if chunk.key_path:
        parts.append(chunk.key_path)
    return ", ".join(parts) if parts else chunk.source_kind
