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

SEVERITY_LEVELS = ("low", "medium", "high", "critical")


class _SafeFormatDict(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


@dataclass(slots=True)
class _FindingCandidate:
    rule_id: str
    category: str
    severity: str
    confidence: float
    matched_text_raw: str
    reason: str
    suggestion: str
    evidence: Evidence
    match_scope: str
    mask_match: bool = True


def build_file_report(
    discovered_file: DiscoveredFile,
    chunks: list[ContentChunk],
    warnings: list[str],
    config: dict[str, Any],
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
            "source_name": "default",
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
    report_cfg = config["report"]
    rules_cfg = config["rules"]
    preview_limit = int(report_cfg["max_snippet_chars"])
    regex_rules = _prepare_regex_rules(rules_cfg["regexes"], context)

    def add_candidate(candidate: _FindingCandidate) -> None:
        signature = (
            candidate.rule_id,
            candidate.evidence.location,
            candidate.matched_text_raw,
        )
        if signature not in seen:
            seen.add(signature)
            candidates.append(candidate)

    lower_path = context["resource_path"].lower()
    lower_name = context["display_name"].lower()

    for keyword in rules_cfg["path_keywords"]:
        if keyword and keyword in lower_path:
            add_candidate(
                _FindingCandidate(
                    rule_id=f"path_keyword:{keyword}",
                    category="path",
                    severity="medium",
                    confidence=0.75,
                    matched_text_raw=keyword,
                    reason=f"Path contains sensitive indicator '{keyword}'.",
                    suggestion="Review whether this file should exist in the scanned tree or be moved to a safer location.",
                    evidence=Evidence(
                        location="path",
                        preview=context["resource_path"],
                    ),
                    match_scope="path",
                    mask_match=False,
                )
            )

    for keyword in rules_cfg["filename_keywords"]:
        if keyword and keyword in lower_name:
            add_candidate(
                _FindingCandidate(
                    rule_id=f"filename_keyword:{keyword}",
                    category="filename",
                    severity="high",
                    confidence=0.9,
                    matched_text_raw=keyword,
                    reason=f"Filename contains sensitive indicator '{keyword}'.",
                    suggestion="Verify that the file does not contain real credentials or private material.",
                    evidence=Evidence(
                        location="filename",
                        preview=context["display_name"],
                    ),
                    match_scope="filename",
                    mask_match=False,
                )
            )

    for rule in regex_rules:
        if "path" in rule["scopes"]:
            _add_regex_candidates(
                add_candidate=add_candidate,
                rule=rule,
                text=context["resource_path"],
                location="path",
                preview=context["resource_path"],
                context=context,
                evidence_fields={},
                match_scope="path",
            )
        if context["scan_kind"] == "path" and "filename" in rule["scopes"]:
            _add_regex_candidates(
                add_candidate=add_candidate,
                rule=rule,
                text=context["display_name"],
                location="filename",
                preview=context["display_name"],
                context=context,
                evidence_fields={},
                match_scope="filename",
            )

    for chunk in chunks:
        preview = _safe_preview(chunk.text, preview_limit)
        location = _format_location(chunk)
        content_scope = _content_scope_for_scan(context["scan_kind"])
        evidence_fields = {
            "line": chunk.line,
            "page": chunk.page,
            "block": chunk.block,
            "key_path": chunk.key_path,
        }

        key_path = (chunk.key_path or "").lower()
        if key_path:
            for sensitive_key in rules_cfg["sensitive_keys"]:
                if sensitive_key in key_path:
                    add_candidate(
                        _FindingCandidate(
                            rule_id=f"sensitive_key:{sensitive_key}",
                            category="key",
                            severity="high",
                            confidence=0.92,
                            matched_text_raw=chunk.text,
                            reason=f"Structured key '{chunk.key_path}' matches sensitive key rule '{sensitive_key}'.",
                            suggestion="Replace real values with placeholders or move them to a secret manager.",
                            evidence=Evidence(
                                location=location,
                                preview=preview,
                                **evidence_fields,
                            ),
                            match_scope=content_scope,
                        )
                    )

        line_match = GENERIC_KEY_VALUE_RE.match(chunk.text)
        if line_match:
            key_name = line_match.group("key").lower()
            raw_value = line_match.group("value")
            for sensitive_key in rules_cfg["sensitive_keys"]:
                if sensitive_key in key_name:
                    add_candidate(
                        _FindingCandidate(
                            rule_id=f"line_key:{sensitive_key}",
                            category="key",
                            severity="high",
                            confidence=0.9,
                            matched_text_raw=raw_value,
                            reason=f"Key '{line_match.group('key')}' looks sensitive.",
                            suggestion="Avoid storing live credentials in source-controlled files.",
                            evidence=Evidence(
                                location=location,
                                preview=_safe_preview(chunk.text, preview_limit),
                                **evidence_fields,
                            ),
                            match_scope=content_scope,
                        )
                    )

        lower_text = chunk.text.lower()
        for keyword in rules_cfg["content_keywords"]:
            if keyword and keyword in lower_text:
                add_candidate(
                    _FindingCandidate(
                        rule_id=f"context_keyword:{keyword}",
                        category="context",
                        severity="low",
                        confidence=0.6,
                        matched_text_raw=keyword,
                        reason=f"Content contains context keyword '{keyword}'.",
                        suggestion="Check whether nearby values should be classified as sensitive.",
                        evidence=Evidence(
                            location=location,
                            preview=preview,
                            **evidence_fields,
                        ),
                        match_scope=content_scope,
                        mask_match=False,
                    )
                )

        for rule in regex_rules:
            if not _regex_scope_applies(rule["scopes"], content_scope):
                continue
            _add_regex_candidates(
                add_candidate=add_candidate,
                rule=rule,
                text=chunk.text,
                location=location,
                preview=preview,
                context=context,
                evidence_fields=evidence_fields,
                match_scope=content_scope,
            )

        entropy_cfg = rules_cfg["entropy"]
        if entropy_cfg["enabled"]:
            for token in _candidate_tokens(chunk.text, int(entropy_cfg["min_length"])):
                if _looks_like_secret_token(token) and _shannon_entropy(token) >= float(entropy_cfg["threshold"]):
                    add_candidate(
                        _FindingCandidate(
                            rule_id="entropy:high_entropy_token",
                            category="entropy",
                            severity="medium",
                            confidence=0.7,
                            matched_text_raw=token,
                            reason="High-entropy token may be an API key, token, or other secret.",
                            suggestion="Check whether the token is synthetic or should be removed and rotated.",
                            evidence=Evidence(
                                location=location,
                                preview=preview,
                                **evidence_fields,
                            ),
                            match_scope=content_scope,
                        )
                    )

    return candidates


def _apply_finding_policies(
    candidates: list[_FindingCandidate],
    config: dict[str, Any],
    context: dict[str, str],
) -> list[_FindingCandidate]:
    allowlists = config.get("allowlists", [])
    overrides = _resolve_overrides(config.get("overrides", {}), context)
    result: list[_FindingCandidate] = []

    for candidate in candidates:
        if _is_allowlisted(candidate, allowlists, context):
            continue

        current = candidate
        for override in overrides:
            if not _policy_matches(override, current, context):
                continue
            current = _apply_override(current, override, context)
            if current is None:
                break

        if current is not None:
            result.append(current)

    return result


def _resolve_overrides(
    overrides: dict[str, Any],
    context: dict[str, str],
) -> list[dict[str, Any]]:
    if context["scan_kind"] == "database":
        source_map = overrides.get("database_sources", {})
    else:
        source_map = overrides.get("path_sources", {})

    selected: list[dict[str, Any]] = []
    source_names: list[str] = []
    for source_name in ("default", context["source_name"]):
        if source_name and source_name not in source_names:
            source_names.append(source_name)

    for source_name in source_names:
        if source_name and source_name in source_map:
            selected.extend(source_map[source_name])
    return selected


def _is_allowlisted(
    candidate: _FindingCandidate,
    allowlists: list[dict[str, Any]],
    context: dict[str, str],
) -> bool:
    for allowlist in allowlists:
        if _policy_matches(allowlist, candidate, context):
            return True
    return False


def _policy_matches(
    policy: dict[str, Any],
    candidate: _FindingCandidate,
    context: dict[str, str],
) -> bool:
    if not policy.get("enabled", True):
        return False
    if policy.get("rule_ids") and candidate.rule_id.lower() not in policy["rule_ids"]:
        return False
    if policy.get("categories") and candidate.category.lower() not in policy["categories"]:
        return False
    if policy.get("resource_types") and context["resource_type"] not in policy["resource_types"]:
        return False
    if policy.get("db_sources"):
        if context["scan_kind"] != "database":
            return False
        if context["source_name"] not in policy["db_sources"]:
            return False
    if policy.get("path_sources"):
        if context["scan_kind"] != "path":
            return False
        if context["source_name"] not in policy["path_sources"]:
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
    if policy.get("scopes") and not _policy_scope_matches(policy["scopes"], candidate.match_scope):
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
        rule_id=candidate.rule_id,
        category=candidate.category,
        severity=candidate.severity,
        confidence=candidate.confidence,
        matched_text=matched_text,
        reason=candidate.reason,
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


def _prepare_regex_rules(
    rules: list[dict[str, Any]],
    context: dict[str, str],
) -> list[dict[str, Any]]:
    prepared: list[dict[str, Any]] = []
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        if not _regex_rule_applies(rule, context):
            continue

        flags = re.IGNORECASE if rule.get("ignore_case", True) else 0
        prepared.append(
            {
                **rule,
                "_compiled": re.compile(rule["pattern"], flags),
            }
        )
    return prepared


def _regex_rule_applies(rule: dict[str, Any], context: dict[str, str]) -> bool:
    resource_types = rule.get("resource_types", [])
    if resource_types and context["resource_type"] not in resource_types:
        return False

    db_sources = rule.get("db_sources", [])
    if db_sources:
        if context["scan_kind"] != "database":
            return False
        if context["source_name"] not in db_sources:
            return False

    return True


def _regex_scope_applies(rule_scopes: list[str], candidate_scope: str) -> bool:
    if candidate_scope in rule_scopes:
        return True
    return "content" in rule_scopes and candidate_scope in {"file_content", "db_schema"}


def _policy_scope_matches(policy_scopes: list[str], candidate_scope: str) -> bool:
    if candidate_scope in policy_scopes:
        return True
    return "content" in policy_scopes and candidate_scope in {"file_content", "db_schema"}


def _content_scope_for_scan(scan_kind: str) -> str:
    return "db_schema" if scan_kind == "database" else "file_content"


def _add_regex_candidates(
    add_candidate: Any,
    rule: dict[str, Any],
    text: str,
    location: str,
    preview: str,
    context: dict[str, str],
    evidence_fields: dict[str, Any],
    match_scope: str,
) -> None:
    for match in rule["_compiled"].finditer(text):
        column = match.start() + 1
        masked_match = _mask_text(match.group(0))
        reason = _render_regex_message(
            template=rule.get("reason", ""),
            fallback=f"Regex rule '{rule['name']}' matched possible sensitive content.",
            rule=rule,
            context=context,
            location=location,
            scope=match_scope,
            matched_text=masked_match,
        )
        suggestion = _render_regex_message(
            template=rule.get("suggestion", ""),
            fallback="Inspect the matched value and replace or redact it if it is real data.",
            rule=rule,
            context=context,
            location=location,
            scope=match_scope,
            matched_text=masked_match,
        )
        add_candidate(
            _FindingCandidate(
                rule_id=f"regex:{rule['name']}",
                category=rule["category"],
                severity=rule["severity"],
                confidence=float(rule.get("confidence", 0.97)),
                matched_text_raw=match.group(0),
                reason=reason,
                suggestion=suggestion,
                evidence=Evidence(
                    location=location,
                    preview=preview,
                    column=column,
                    **evidence_fields,
                ),
                match_scope=match_scope,
            )
        )


def _render_regex_message(
    template: str,
    fallback: str,
    rule: dict[str, Any],
    context: dict[str, str],
    location: str,
    scope: str,
    matched_text: str,
) -> str:
    if not template:
        return fallback

    values = _SafeFormatDict(
        rule_name=rule["name"],
        rule_id=f"regex:{rule['name']}",
        category=rule["category"],
        severity=rule["severity"],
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
        rule_id=candidate.rule_id,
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
