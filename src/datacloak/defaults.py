from __future__ import annotations

from copy import deepcopy
from typing import Any

import yaml


DEFAULT_CONFIG: dict[str, Any] = {
    "scan": {
        "include_paths": ["."],
        "exclude_paths": [
            ".git",
            ".venv",
            "__pycache__",
            "node_modules",
            "dist",
            "build",
            ".datacloak-output",
            "datacloak.egg-info",
        ],
        "include_extensions": [
            ".ini",
            ".properties",
            ".json",
            ".yaml",
            ".yml",
            ".toml",
            ".py",
            ".js",
            ".ts",
            ".java",
            ".go",
            ".md",
            ".txt",
            ".csv",
            ".docx",
            ".pdf",
        ],
        "include_file_patterns": [
            ".env",
            ".env.*",
        ],
        "max_file_size_mb": 20,
        "follow_symlinks": False,
    },
    "rules": {
        "path_keywords": [
            "secret",
            "secrets",
            "credential",
            "credentials",
            "private",
            "backup",
            "dump",
            "token",
        ],
        "filename_keywords": [
            ".env",
            "id_rsa",
            "id_dsa",
            "credentials.json",
            ".npmrc",
            ".pypirc",
        ],
        "sensitive_keys": [
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "api_key",
            "access_key",
            "private_key",
            "client_secret",
            "refresh_token",
            "auth",
        ],
        "content_keywords": [
            "身份证",
            "银行卡",
            "手机号",
            "邮箱",
            "passport",
            "salary",
            "ssn",
            "medical",
        ],
        "regexes": [
            {
                "name": "private_key",
                "pattern": "-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----",
                "severity": "critical",
                "category": "secret",
                "ignore_case": False,
            },
            {
                "name": "jwt",
                "pattern": "eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9._-]+\\.[A-Za-z0-9._-]+",
                "severity": "high",
                "category": "token",
                "ignore_case": False,
            },
            {
                "name": "aws_access_key",
                "pattern": "AKIA[0-9A-Z]{16}",
                "severity": "high",
                "category": "secret",
                "ignore_case": False,
            },
        ],
        "entropy": {
            "enabled": True,
            "min_length": 20,
            "threshold": 4.0,
        },
    },
    "report": {
        "output_dir": ".datacloak-output",
        "formats": ["json", "markdown"],
        "include_snippets": True,
        "max_snippet_chars": 160,
        "write_effective_config": True,
    },
}


def copy_default_config() -> dict[str, Any]:
    return deepcopy(DEFAULT_CONFIG)


def render_default_config() -> str:
    return yaml.safe_dump(DEFAULT_CONFIG, sort_keys=False, allow_unicode=True)
