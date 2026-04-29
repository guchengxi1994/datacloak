from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .models import ContentChunk, ExtractedContent

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


def extract_content(path: Path, file_type: str) -> ExtractedContent:
    if file_type == "docx":
        return _extract_docx(path)
    if file_type == "pdf":
        return _extract_pdf(path)
    if file_type == "env":
        return _extract_env(path)
    if file_type == "config":
        return _extract_config(path)
    return _extract_text(path, file_type)


def _extract_text(path: Path, file_type: str) -> ExtractedContent:
    text = _read_text(path)
    chunks = [
        ContentChunk(text=line, source_kind="line", line=index)
        for index, line in enumerate(text.splitlines(), start=1)
        if line.strip()
    ]
    return ExtractedContent(file_type=file_type, chunks=chunks)


def _extract_env(path: Path) -> ExtractedContent:
    text = _read_text(path)
    chunks: list[ContentChunk] = []
    for index, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, value = _split_key_value(stripped)
        if key is not None:
            chunks.append(
                ContentChunk(
                    text=f"{key}={value}",
                    source_kind="key_value",
                    line=index,
                    key_path=key,
                )
            )
        else:
            chunks.append(ContentChunk(text=stripped, source_kind="line", line=index))
    return ExtractedContent(file_type="env", chunks=chunks)


def _extract_config(path: Path) -> ExtractedContent:
    text = _read_text(path)
    chunks: list[ContentChunk] = [
        ContentChunk(text=line, source_kind="line", line=index)
        for index, line in enumerate(text.splitlines(), start=1)
        if line.strip()
    ]

    try:
        data = _parse_structured_config(path, text)
    except Exception as exc:
        return ExtractedContent(
            file_type="config",
            chunks=chunks,
            warnings=[f"structured parse fallback: {exc}"],
        )

    for key_path, value in _flatten_values(data):
        if value is None:
            continue
        preview = _stringify_scalar(value)
        line = _find_line_for_key(text, key_path.split(".")[-1])
        chunks.append(
            ContentChunk(
                text=f"{key_path}={preview}",
                source_kind="key_value",
                line=line,
                key_path=key_path,
            )
        )

    return ExtractedContent(file_type="config", chunks=chunks)


def _extract_docx(path: Path) -> ExtractedContent:
    try:
        from docx import Document
    except Exception as exc:  # pragma: no cover
        return ExtractedContent(file_type="docx", warnings=[f"docx extractor unavailable: {exc}"])

    document = Document(str(path))
    chunks: list[ContentChunk] = []
    for index, paragraph in enumerate(document.paragraphs, start=1):
        if paragraph.text.strip():
            chunks.append(
                ContentChunk(
                    text=paragraph.text.strip(),
                    source_kind="paragraph",
                    block=f"paragraph {index}",
                )
            )
    return ExtractedContent(file_type="docx", chunks=chunks)


def _extract_pdf(path: Path) -> ExtractedContent:
    try:
        import fitz
    except Exception as exc:  # pragma: no cover
        return ExtractedContent(file_type="pdf", warnings=[f"pdf extractor unavailable: {exc}"])

    chunks: list[ContentChunk] = []
    with fitz.open(path) as document:
        for page_number, page in enumerate(document, start=1):
            page_text = page.get_text("text")
            for line_number, line in enumerate(page_text.splitlines(), start=1):
                if line.strip():
                    chunks.append(
                        ContentChunk(
                            text=line.strip(),
                            source_kind="page_line",
                            line=line_number,
                            page=page_number,
                        )
                    )
    return ExtractedContent(file_type="pdf", chunks=chunks)


def _read_text(path: Path) -> str:
    encodings = ("utf-8", "utf-8-sig", "gb18030", "latin-1")
    for encoding in encodings:
        try:
            return path.read_text(encoding=encoding)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="replace")


def _parse_structured_config(path: Path, text: str) -> Any:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return json.loads(text)
    if suffix in {".yaml", ".yml"}:
        return yaml.safe_load(text)
    if suffix == ".toml":
        return tomllib.loads(text)
    raise ValueError("no structured parser for this file type")


def _flatten_values(data: Any, prefix: str = "") -> list[tuple[str, Any]]:
    if isinstance(data, dict):
        items: list[tuple[str, Any]] = []
        for key, value in data.items():
            next_prefix = f"{prefix}.{key}" if prefix else str(key)
            items.extend(_flatten_values(value, next_prefix))
        return items

    if isinstance(data, list):
        items = []
        for index, value in enumerate(data):
            next_prefix = f"{prefix}[{index}]"
            items.extend(_flatten_values(value, next_prefix))
        return items

    return [(prefix, data)]


def _stringify_scalar(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def _find_line_for_key(text: str, key_name: str) -> int | None:
    needle = key_name.lower()
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line.lower():
            return index
    return None


def _split_key_value(text: str) -> tuple[str | None, str]:
    if "=" in text:
        key, value = text.split("=", 1)
        return key.strip(), value.strip()
    if ":" in text:
        key, value = text.split(":", 1)
        return key.strip(), value.strip()
    return None, text
