from __future__ import annotations

from copy import deepcopy
from textwrap import dedent
from typing import Any

import yaml


class _IndentedSafeDumper(yaml.SafeDumper):
    def increase_indent(self, flow: bool = False, indentless: bool = False) -> Any:
        return super().increase_indent(flow, False)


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
        "content_keywords": [],
        "regexes": [
            {
                "name": "email_address",
                "pattern": "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
                "severity": "medium",
                "category": "pii",
                "ignore_case": True,
                "enabled": True,
                "scopes": ["content"],
                "resource_types": [],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a possible email address at {location}.",
                "suggestion": "Check whether the address is real personal data and redact it when needed.",
                "confidence": 0.9,
            },
            {
                "name": "china_mainland_mobile",
                "pattern": "(?<!\\d)(?:\\+?86[- ]?)?1[3-9]\\d{9}(?!\\d)",
                "severity": "medium",
                "category": "pii",
                "ignore_case": False,
                "enabled": True,
                "scopes": ["content"],
                "resource_types": [],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a possible mainland China mobile number at {location}.",
                "suggestion": "Check whether the phone number is real personal data and mask or redact it when needed.",
                "confidence": 0.92,
            },
            {
                "name": "china_resident_id_card",
                "pattern": "(?<!\\d)(?:[1-9]\\d{5}(?:18|19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx]|[1-9]\\d{7}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3})(?!\\d)",
                "severity": "high",
                "category": "pii",
                "ignore_case": False,
                "enabled": True,
                "scopes": ["content"],
                "resource_types": [],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a possible China resident ID number at {location}.",
                "suggestion": "Check whether the ID number is real personal data and redact it when needed.",
                "confidence": 0.95,
            },
            {
                "name": "private_key",
                "pattern": "-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----",
                "severity": "critical",
                "category": "secret",
                "ignore_case": False,
                "enabled": True,
                "scopes": ["file_content"],
                "resource_types": [],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a private-key header at {location}.",
                "suggestion": "Remove embedded private keys from project files and rotate the credential if it is real.",
                "confidence": 0.99,
            },
            {
                "name": "jwt",
                "pattern": "eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9._-]+\\.[A-Za-z0-9._-]+",
                "severity": "high",
                "category": "token",
                "ignore_case": False,
                "enabled": True,
                "scopes": ["content"],
                "resource_types": [],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a possible JWT token at {location}.",
                "suggestion": "Check whether the token is real and replace it with a placeholder or test fixture.",
                "confidence": 0.97,
            },
            {
                "name": "aws_access_key",
                "pattern": "AKIA[0-9A-Z]{16}",
                "severity": "high",
                "category": "secret",
                "ignore_case": False,
                "enabled": True,
                "scopes": ["content"],
                "resource_types": [],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a possible AWS access key at {location}.",
                "suggestion": "Move the credential out of source-controlled content and rotate it if necessary.",
                "confidence": 0.98,
            },
            {
                "name": "sensitive_db_column_name",
                "pattern": "column_name=[A-Za-z0-9_\\-]*(?:id[_-]?card|identity[_-]?(?:no|number)|bank[_-]?card|mobile(?:_number)?|phone(?:_number)?|salary|email|passport|ssn|身份证(?:号)?|银行卡(?:号)?|手机号|邮箱)[A-Za-z0-9_\\-]*",
                "severity": "medium",
                "category": "schema",
                "ignore_case": True,
                "enabled": True,
                "scopes": ["db_schema"],
                "resource_types": ["database_table"],
                "db_sources": [],
                "reason": "Regex rule '{rule_name}' matched a sensitive-looking database column name at {location}.",
                "suggestion": "Review whether the table or column needs masking, access control, or fake-data handling.",
                "confidence": 0.82,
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
    "database": {
        "sources": [
            {
                "name": "local_sqlite",
                "enabled": False,
                "dialect": "sqlite",
                "dsn": "sqlite:///./sample.db",
                "dsn_env": "",
                "scan_mode": "schema_only",
                "include_schemas": [],
                "exclude_schemas": [],
                "include_tables": [],
                "exclude_tables": [],
                "include_columns": [],
                "exclude_columns": [],
                "sample_rows": 0,
                "allow_sample_data": False,
                "read_only_required": True,
                "fail_if_not_read_only": True,
                "connect_timeout_seconds": 5,
            }
        ]
    },
    "allowlists": [],
    "overrides": {
        "path_sources": {},
        "database_sources": {},
    },
}

EMPTY_RULESET: dict[str, Any] = {
    "path_keywords": [],
    "filename_keywords": [],
    "sensitive_keys": [],
    "content_keywords": [],
    "regexes": [],
    "entropy": {
        "enabled": False,
        "min_length": 20,
        "threshold": 4.0,
    },
}

SIMPLE_TEMPLATE_CONFIG: dict[str, Any] = {
    "scan": {
        "include_paths": ["."],
    },
    "report": {
        "output_dir": ".datacloak-output",
    },
    "rules": deepcopy(DEFAULT_CONFIG["rules"]),
    "allowlists": [],
    "overrides": {
        "path_sources": {},
        "database_sources": {},
    },
}

SIMPLE_TEMPLATE_HEADER = dedent(
    """
    # Datacloak config template
    # Active detection rules are listed explicitly below.
    # If a config file defines no rules, Datacloak does not enable hidden detection rules for it.
    # Tip: `datacloak init-config --full` writes a commented full reference template.
    """
).strip()

SIMPLE_TEMPLATE_EXAMPLES = dedent(
    """

    # Optional examples:
    #
    # allowlists:
    #   - name: ignore_test_qq_mail
    #     rule_ids:
    #       - regex:email_address
    #     match_patterns:
    #       - '@qq\\.com$'
    #     path_patterns:
    #       - '*fixtures*'
    #
    # overrides:
    #   database_sources:
    #     analytics_db:
    #       rule_overrides:
    #         - name: ignore_qq_email_column
    #           rule_ids:
    #             - regex:sensitive_db_column_name
    #           match_patterns:
    #             - '^column_name=qq_email$'
    #           action: ignore
    #
    # database:
    #   sources:
    #     - name: local_sqlite
    #       enabled: true
    #       dialect: sqlite
    #       dsn: sqlite:///./sample.db
    #       scan_mode: schema_only
    #       read_only_required: true
    #       fail_if_not_read_only: true
    #       connect_timeout_seconds: 5
    """
).rstrip()

FULL_CONFIG_TEMPLATE = dedent(
    """
    # Datacloak config template
    # Active detection rules are written explicitly in this file.
    # If you remove all rules, the scan produces no findings.
    # Commented examples are ignored by the loader.

    scan:
      # Relative paths resolve from the config file location.
      include_paths:
        - .
      exclude_paths:
        - .git
        - .venv
        - __pycache__
        - node_modules
        - dist
        - build
        - .datacloak-output
        - datacloak.egg-info
      include_extensions:
        - .ini
        - .properties
        - .json
        - .yaml
        - .yml
        - .toml
        - .py
        - .js
        - .ts
        - .java
        - .go
        - .md
        - .txt
        - .csv
        - .docx
        - .pdf
      # Patterns are useful for files like .env and .env.local.
      include_file_patterns:
        - .env
        - .env.*
      max_file_size_mb: 20
      follow_symlinks: false

    rules:
      path_keywords:
        - secret
        - secrets
        - credential
        - credentials
        - private
        - backup
        - dump
        - token
      filename_keywords:
        - .env
        - id_rsa
        - id_dsa
        - credentials.json
        - .npmrc
        - .pypirc
      sensitive_keys:
        - password
        - passwd
        - pwd
        - secret
        - token
        - api_key
        - access_key
        - private_key
        - client_secret
        - refresh_token
        - auth
      content_keywords:
        - 身份证
        - 银行卡
        - 手机号
        - 邮箱
        - passport
        - salary
        - ssn
        - medical
      # scopes:
      # - path: match against the full resource path
      # - filename: match against file name only
      # - content: match both file content and DB schema text
      # - file_content: match only extracted file content
      # - db_schema: match only DB schema metadata
      regexes:
        - name: email_address
          pattern: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}'
          severity: medium
          category: pii
          ignore_case: true
          enabled: true
          scopes:
            - content
          resource_types: []
          # Optional filter by configured DB source name.
          db_sources: []
          reason: Regex rule '{rule_name}' matched a possible email address at {location}.
          suggestion: Check whether the address is real personal data and redact it when needed.
          confidence: 0.9
        - name: private_key
          pattern: '-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----'
          severity: critical
          category: secret
          ignore_case: false
          enabled: true
          scopes:
            - file_content
          resource_types: []
          db_sources: []
          reason: Regex rule '{rule_name}' matched a private-key header at {location}.
          suggestion: Remove embedded private keys from project files and rotate the credential if it is real.
          confidence: 0.99
        - name: jwt
          pattern: 'eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9._-]+\\.[A-Za-z0-9._-]+'
          severity: high
          category: token
          ignore_case: false
          enabled: true
          scopes:
            - content
          resource_types: []
          db_sources: []
          reason: Regex rule '{rule_name}' matched a possible JWT token at {location}.
          suggestion: Check whether the token is real and replace it with a placeholder or test fixture.
          confidence: 0.97
        - name: aws_access_key
          pattern: 'AKIA[0-9A-Z]{16}'
          severity: high
          category: secret
          ignore_case: false
          enabled: true
          scopes:
            - content
          resource_types: []
          db_sources: []
          reason: Regex rule '{rule_name}' matched a possible AWS access key at {location}.
          suggestion: Move the credential out of source-controlled content and rotate it if necessary.
          confidence: 0.98
      entropy:
        enabled: true
        min_length: 20
        threshold: 4.0

    report:
      output_dir: .datacloak-output
      formats:
        - json
        - markdown
      include_snippets: true
      max_snippet_chars: 160
      write_effective_config: true

    database:
      sources:
        # Enable and fill dsn or dsn_env before using `datacloak scan db`.
        - name: local_sqlite
          enabled: false
          dialect: sqlite
          dsn: sqlite:///./sample.db
          dsn_env: ''
          scan_mode: schema_only
          include_schemas: []
          exclude_schemas: []
          include_tables: []
          exclude_tables: []
          include_columns: []
          exclude_columns: []
          sample_rows: 0
          allow_sample_data: false
          read_only_required: true
          fail_if_not_read_only: true
          connect_timeout_seconds: 5

    # Allowlists suppress a finding after a rule already matched.
    # Common filters: rule_ids, categories, match_patterns, resource_types,
    # db_sources, path_sources, path_patterns, key_paths, scopes.
    allowlists: []

    # Example allowlist:
    # allowlists:
    #   - name: ignore_test_qq_mail
    #     rule_ids:
    #       - regex:email_address
    #     match_patterns:
    #       - '@qq\\.com$'
    #     path_sources:
    #       - default
    #     path_patterns:
    #       - '*fixtures*'
    #       - '*mock*'

    # Overrides keep the finding but adjust handling after detection.
    # `path_sources.default` is the shared baseline for path scans.
    # `database_sources.default` is the shared baseline for all DB scans.
    # `database_sources.<source_name>` adds source-specific behavior.
    overrides:
      path_sources: {}
      database_sources: {}

    # Example overrides:
    # overrides:
    #   path_sources:
    #     default:
    #       rule_overrides:
    #         - name: upgrade_email_in_release_bundle
    #           rule_ids:
    #             - regex:email_address
    #           path_patterns:
    #             - '*release*'
    #           action: upgrade
    #   database_sources:
    #     default:
    #       rule_overrides:
    #         - name: baseline_db_email_columns
    #           rule_ids:
    #             - regex:email_column_name
    #           action: downgrade
    #           reason: Email-like schema content is tracked as a baseline DB risk at {location}.
    #     analytics_db:
    #       rule_overrides:
    #         - name: ignore_qq_email_column
    #           rule_ids:
    #             - regex:email_column_name
    #           match_patterns:
    #             - '^column_name=qq_email$'
    #           action: ignore
    """
).lstrip()


def copy_default_config() -> dict[str, Any]:
    return deepcopy(DEFAULT_CONFIG)


def copy_user_config_base() -> dict[str, Any]:
    config = copy_default_config()
    config["rules"] = deepcopy(EMPTY_RULESET)
    return config


def render_default_config(full: bool = False) -> str:
    if full:
        return FULL_CONFIG_TEMPLATE

    body = yaml.dump(
        SIMPLE_TEMPLATE_CONFIG,
        Dumper=_IndentedSafeDumper,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    ).rstrip()
    return f"{SIMPLE_TEMPLATE_HEADER}\n\n{body}\n{SIMPLE_TEMPLATE_EXAMPLES}\n"
