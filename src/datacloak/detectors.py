from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from .discovery import DiscoveredFile
from .models import ContentChunk, Evidence, FileReport, Finding, SEVERITY_SCORES


GENERIC_KEY_VALUE_RE = re.compile(
    r"^\s*(?:export\s+)?[\"']?(?P<key>[A-Za-z0-9_.-]+)[\"']?\s*[:=]\s*(?P<value>.+?)\s*$"
)


def build_file_report(
    discovered_file: DiscoveredFile,
    chunks: list[ContentChunk],
    warnings: list[str],
    config: dict[str, Any],
) -> FileReport | None:
    findings = _detect_findings(discovered_file, chunks, config)
    if not findings:
        return None

    risk_score = sum(SEVERITY_SCORES[item.severity] for item in findings)
    risk_level = max(findings, key=lambda item: SEVERITY_SCORES[item.severity]).severity
    return FileReport(
        path=discovered_file.display_path,
        file_type=discovered_file.file_type,
        risk_score=risk_score,
        risk_level=risk_level,
        findings=findings,
        warnings=warnings,
    )


def _detect_findings(
    discovered_file: DiscoveredFile,
    chunks: list[ContentChunk],
    config: dict[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    report_cfg = config["report"]
    rules_cfg = config["rules"]
    preview_limit = int(report_cfg["max_snippet_chars"])

    def add_finding(finding: Finding) -> None:
        signature = (
            finding.rule_id,
            finding.evidence.location,
            finding.matched_text,
        )
        if signature not in seen:
            seen.add(signature)
            findings.append(finding)

    lower_path = discovered_file.display_path.lower()
    lower_name = Path(discovered_file.display_path).name.lower()

    for keyword in rules_cfg["path_keywords"]:
        if keyword and keyword in lower_path:
            add_finding(
                Finding(
                    rule_id=f"path_keyword:{keyword}",
                    category="path",
                    severity="medium",
                    confidence=0.75,
                    matched_text=keyword,
                    reason=f"Path contains sensitive indicator '{keyword}'.",
                    suggestion="Review whether this file should exist in the scanned tree or be moved to a safer location.",
                    evidence=Evidence(
                        location="path",
                        preview=discovered_file.display_path,
                    ),
                )
            )

    for keyword in rules_cfg["filename_keywords"]:
        if keyword and keyword in lower_name:
            add_finding(
                Finding(
                    rule_id=f"filename_keyword:{keyword}",
                    category="filename",
                    severity="high",
                    confidence=0.9,
                    matched_text=keyword,
                    reason=f"Filename contains sensitive indicator '{keyword}'.",
                    suggestion="Verify that the file does not contain real credentials or private material.",
                    evidence=Evidence(
                        location="filename",
                        preview=discovered_file.display_path,
                    ),
                )
            )

    for chunk in chunks:
        preview = _safe_preview(chunk.text, preview_limit)
        location = _format_location(chunk)

        key_path = (chunk.key_path or "").lower()
        if key_path:
            for sensitive_key in rules_cfg["sensitive_keys"]:
                if sensitive_key in key_path:
                    add_finding(
                        Finding(
                            rule_id=f"sensitive_key:{sensitive_key}",
                            category="key",
                            severity="high",
                            confidence=0.92,
                            matched_text=_mask_value_from_text(chunk.text),
                            reason=f"Structured key '{chunk.key_path}' matches sensitive key rule '{sensitive_key}'.",
                            suggestion="Replace real values with placeholders or move them to a secret manager.",
                            evidence=Evidence(
                                location=location,
                                preview=preview,
                                line=chunk.line,
                                page=chunk.page,
                                block=chunk.block,
                                key_path=chunk.key_path,
                            ),
                        )
                    )

        line_match = GENERIC_KEY_VALUE_RE.match(chunk.text)
        if line_match:
            key_name = line_match.group("key").lower()
            raw_value = line_match.group("value")
            for sensitive_key in rules_cfg["sensitive_keys"]:
                if sensitive_key in key_name:
                    add_finding(
                        Finding(
                            rule_id=f"line_key:{sensitive_key}",
                            category="key",
                            severity="high",
                            confidence=0.9,
                            matched_text=_mask_text(raw_value),
                            reason=f"Key '{line_match.group('key')}' looks sensitive.",
                            suggestion="Avoid storing live credentials in source-controlled files.",
                            evidence=Evidence(
                                location=location,
                                preview=_safe_preview(chunk.text, preview_limit),
                                line=chunk.line,
                                page=chunk.page,
                                block=chunk.block,
                            ),
                        )
                    )

        lower_text = chunk.text.lower()
        for keyword in rules_cfg["content_keywords"]:
            if keyword and keyword in lower_text:
                add_finding(
                    Finding(
                        rule_id=f"context_keyword:{keyword}",
                        category="context",
                        severity="low",
                        confidence=0.6,
                        matched_text=keyword,
                        reason=f"Content contains context keyword '{keyword}'.",
                        suggestion="Check whether nearby values should be classified as sensitive.",
                        evidence=Evidence(
                            location=location,
                            preview=preview,
                            line=chunk.line,
                            page=chunk.page,
                            block=chunk.block,
                            key_path=chunk.key_path,
                        ),
                    )
                )

        for rule in rules_cfg["regexes"]:
            flags = re.IGNORECASE if rule.get("ignore_case", True) else 0
            pattern = re.compile(rule["pattern"], flags)
            for match in pattern.finditer(chunk.text):
                column = match.start() + 1
                add_finding(
                    Finding(
                        rule_id=f"regex:{rule['name']}",
                        category=rule["category"],
                        severity=rule["severity"],
                        confidence=0.97,
                        matched_text=_mask_text(match.group(0)),
                        reason=f"Regex rule '{rule['name']}' matched possible sensitive content.",
                        suggestion="Inspect the matched value and replace or redact it if it is real data.",
                        evidence=Evidence(
                            location=location,
                            preview=preview,
                            line=chunk.line,
                            column=column,
                            page=chunk.page,
                            block=chunk.block,
                            key_path=chunk.key_path,
                        ),
                    )
                )

        entropy_cfg = rules_cfg["entropy"]
        if entropy_cfg["enabled"]:
            for token in _candidate_tokens(chunk.text, int(entropy_cfg["min_length"])):
                if _looks_like_secret_token(token) and _shannon_entropy(token) >= float(entropy_cfg["threshold"]):
                    add_finding(
                        Finding(
                            rule_id="entropy:high_entropy_token",
                            category="entropy",
                            severity="medium",
                            confidence=0.7,
                            matched_text=_mask_text(token),
                            reason="High-entropy token may be an API key, token, or other secret.",
                            suggestion="Check whether the token is synthetic or should be removed and rotated.",
                            evidence=Evidence(
                                location=location,
                                preview=preview,
                                line=chunk.line,
                                page=chunk.page,
                                block=chunk.block,
                                key_path=chunk.key_path,
                            ),
                        )
                    )

    return findings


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


def _mask_value_from_text(text: str) -> str:
    match = GENERIC_KEY_VALUE_RE.match(text)
    if not match:
        return _safe_preview(text, 80)
    return f"{match.group('key')}={_mask_text(match.group('value'))}"


def _mask_text(text: str) -> str:
    normalized = text.strip().strip("\"'")
    if len(normalized) <= 8:
        return "*" * len(normalized)
    return f"{normalized[:4]}***{normalized[-4:]}"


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
