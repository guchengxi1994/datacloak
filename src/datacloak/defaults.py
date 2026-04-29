from __future__ import annotations

from copy import deepcopy
from textwrap import dedent
from typing import Any

import yaml


class _IndentedSafeDumper(yaml.SafeDumper):
    def increase_indent(self, flow: bool = False, indentless: bool = False) -> Any:
        return super().increase_indent(flow, False)


DEFAULT_CONFIG: dict[str, Any] = {
    "targets": {
        "paths": [
            {
                "name": "default_files",
                "enabled": True,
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
            }
        ],
        "databases": [
            {
                "name": "local_sqlite",
                "enabled": False,
                "dialect": "sqlite",
                "dsn": "sqlite:///./sample.db",
                "dsn_env": "",
                "scan_mode": "schema_only",
                "sample_rows": 0,
                "allow_sample_data": False,
                "scope": {
                    "include_schemas": [],
                    "exclude_schemas": [],
                    "include_tables": [],
                    "exclude_tables": [],
                    "include_columns": [],
                    "exclude_columns": [],
                },
                "safety": {
                    "read_only_required": True,
                    "fail_if_not_read_only": True,
                    "connect_timeout_seconds": 5,
                },
            }
        ],
    },
    "rules": {
        "types": {
            "password": {
                "enabled": True,
                "custom_rules": {
                    "key_patterns": ["password", "passwd", "pwd"],
                    "validators": ["weak_password"],
                    "validator_options": {
                        "weak_password": {
                            "min_length": 8,
                            "min_entropy": 40,
                            "dictionary": sorted(
                                [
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
                                ]
                            ),
                        }
                    },
                    "ignore_values": ["${*}", "***", "<secret>", "changeme"],
                    "scopes": ["content"],
                },
                "result": {
                    "category": "secret",
                    "severity": "high",
                    "confidence": 0.92,
                    "reason": "Type '{finding_type}' matched a password-like value at {location}.",
                    "suggestion": "Replace real passwords with placeholders or move them to a secret manager.",
                    "mask_match": True,
                },
            },
            "api_key": {
                "enabled": True,
                "custom_rules": {
                    "key_patterns": ["api_key", "access_key", "client_secret", "*_secret"],
                    "value_patterns": ["AKIA[0-9A-Z]{16}", "sk-[A-Za-z0-9]{20,}"],
                    "min_entropy": 3.8,
                    "min_length": 20,
                    "scopes": ["content"],
                },
                "result": {
                    "category": "secret",
                    "severity": "high",
                    "confidence": 0.96,
                    "reason": "Type '{finding_type}' matched a possible API key or application secret at {location}.",
                    "suggestion": "Rotate the credential if it is real and replace it with a placeholder.",
                    "mask_match": True,
                },
            },
            "private_key": {
                "enabled": True,
                "custom_rules": {
                    "value_patterns": ["-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----"],
                    "scopes": ["file_content"],
                },
                "result": {
                    "category": "secret",
                    "severity": "critical",
                    "confidence": 0.99,
                    "reason": "Type '{finding_type}' matched a private-key header at {location}.",
                    "suggestion": "Remove embedded private keys from project files and rotate the credential if it is real.",
                    "mask_match": True,
                },
            },
            "pii_email": {
                "enabled": True,
                "custom_rules": {
                    "value_patterns": ["[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"],
                    "scopes": ["content"],
                },
                "result": {
                    "category": "pii",
                    "severity": "medium",
                    "confidence": 0.9,
                    "reason": "Type '{finding_type}' matched a possible email address at {location}.",
                    "suggestion": "Check whether the address is real personal data and redact it when needed.",
                    "mask_match": False,
                },
            },
            "china_mobile": {
                "enabled": True,
                "custom_rules": {
                    "value_patterns": ["(?<!\\d)(?:\\+?86[- ]?)?1[3-9]\\d{9}(?!\\d)"],
                    "scopes": ["content"],
                },
                "result": {
                    "category": "pii",
                    "severity": "medium",
                    "confidence": 0.92,
                    "reason": "Type '{finding_type}' matched a possible mainland China mobile number at {location}.",
                    "suggestion": "Check whether the phone number is real personal data and mask or redact it when needed.",
                    "mask_match": False,
                },
            },
            "china_resident_id": {
                "enabled": True,
                "custom_rules": {
                    "value_patterns": [
                        "(?<!\\d)(?:[1-9]\\d{5}(?:18|19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx]|[1-9]\\d{7}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3})(?!\\d)"
                    ],
                    "scopes": ["content"],
                },
                "result": {
                    "category": "pii",
                    "severity": "high",
                    "confidence": 0.95,
                    "reason": "Type '{finding_type}' matched a possible China resident ID number at {location}.",
                    "suggestion": "Check whether the ID number is real personal data and redact it when needed.",
                    "mask_match": False,
                },
            },
            "db_sensitive_column": {
                "enabled": True,
                "custom_rules": {
                    "key_patterns": ["email", "mobile", "phone", "salary", "ssn", "passport", "id_card"],
                    "content_patterns": ["column_name="],
                    "scopes": ["db_schema"],
                    "resource_types": ["database_table"],
                },
                "result": {
                    "category": "schema",
                    "severity": "medium",
                    "confidence": 0.82,
                    "reason": "Type '{finding_type}' matched a sensitive-looking database column at {location}.",
                    "suggestion": "Review whether the table or column needs masking, access control, or fake-data handling.",
                    "mask_match": True,
                },
            },
        }
    },
    "report": {
        "output_dir": ".datacloak-output",
        "formats": ["json", "markdown"],
        "include_snippets": True,
        "max_snippet_chars": 160,
        "write_effective_config": True,
    },
    "policies": {
        "allow": [],
        "overrides": [],
    },
}

EMPTY_RULESET: dict[str, Any] = {
    "types": {},
}

SIMPLE_TEMPLATE_CONFIG: dict[str, Any] = {
    "targets": deepcopy(DEFAULT_CONFIG["targets"]),
    "report": {
        "output_dir": ".datacloak-output",
    },
    "rules": deepcopy(DEFAULT_CONFIG["rules"]),
    "policies": {
        "allow": [],
        "overrides": [],
    },
}

SIMPLE_TEMPLATE_HEADER = dedent(
    """
    # Datacloak config template
    # Targets define where to scan.
    # Rules define how to classify findings by type.
    # Tip: `datacloak init-config --full` writes a commented full reference template.
    """
).strip()

SIMPLE_TEMPLATE_EXAMPLES = dedent(
    """

    # Optional examples:
    #
    # policies:
    #   allow:
    #     - name: ignore_test_email
    #       types:
    #         - pii_email
    #       path_patterns:
    #         - '*fixtures*'
    #       match_patterns:
    #         - '@qq\\.com$'
    #
    #   overrides:
    #     - name: upgrade_prod_api_keys
    #       types:
    #         - api_key
    #       target_names:
    #         - default_files
    #       path_patterns:
    #         - '*release*'
    #       action: upgrade
    """
).rstrip()

FULL_CONFIG_TEMPLATE = dedent(
    """
    # Datacloak config template
    # targets: where the scanner reads from
    # rules.types: how findings are detected and classified
    # policies: post-detection exceptions and severity adjustments

    targets:
      paths:
        - name: default_files
          enabled: true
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
          include_file_patterns:
            - .env
            - .env.*
          max_file_size_mb: 20
          follow_symlinks: false

      databases:
        - name: local_sqlite
          enabled: false
          dialect: sqlite
          dsn: sqlite:///./sample.db
          dsn_env: ''
          scan_mode: schema_only
          sample_rows: 0
          allow_sample_data: false
          scope:
            include_schemas: []
            exclude_schemas: []
            include_tables: []
            exclude_tables: []
            include_columns: []
            exclude_columns: []
          safety:
            read_only_required: true
            fail_if_not_read_only: true
            connect_timeout_seconds: 5

    rules:
      types:
        password:
          custom_rules:
            key_patterns:
              - password
              - passwd
              - pwd
            validators:
              - weak_password
            validator_options:
              weak_password:
                min_length: 8
                min_entropy: 40
                dictionary:
                  - 123456
                  - 12345678
                  - 123456789
                  - admin
                  - admin123
                  - changeme
                  - default
                  - password
                  - password123
                  - qwerty
                  - secret
                  - test
                  - welcome
            ignore_values:
              - ${*}
              - '***'
              - <secret>
              - changeme
            scopes:
              - content
          result:
            category: secret
            severity: high
            confidence: 0.92
            reason: Type '{finding_type}' matched a password-like value at {location}.
            suggestion: Replace real passwords with placeholders or move them to a secret manager.
            mask_match: true

        api_key:
          custom_rules:
            key_patterns:
              - api_key
              - access_key
              - client_secret
              - '*_secret'
            value_patterns:
              - 'AKIA[0-9A-Z]{16}'
              - 'sk-[A-Za-z0-9]{20,}'
            min_entropy: 3.8
            min_length: 20
            scopes:
              - content
          result:
            category: secret
            severity: high
            confidence: 0.96
            reason: Type '{finding_type}' matched a possible API key or application secret at {location}.
            suggestion: Rotate the credential if it is real and replace it with a placeholder.
            mask_match: true

        private_key:
          custom_rules:
            value_patterns:
              - '-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----'
            scopes:
              - file_content
          result:
            category: secret
            severity: critical
            confidence: 0.99
            reason: Type '{finding_type}' matched a private-key header at {location}.
            suggestion: Remove embedded private keys from project files and rotate the credential if it is real.
            mask_match: true

        pii_email:
          custom_rules:
            value_patterns:
              - '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}'
            scopes:
              - content
          result:
            category: pii
            severity: medium
            confidence: 0.9
            reason: Type '{finding_type}' matched a possible email address at {location}.
            suggestion: Check whether the address is real personal data and redact it when needed.
            mask_match: false

        db_sensitive_column:
          custom_rules:
            key_patterns:
              - email
              - mobile
              - phone
              - salary
              - ssn
              - passport
              - id_card
            content_patterns:
              - column_name=
            scopes:
              - db_schema
            resource_types:
              - database_table
          result:
            category: schema
            severity: medium
            confidence: 0.82
            reason: Type '{finding_type}' matched a sensitive-looking database column at {location}.
            suggestion: Review whether the table or column needs masking, access control, or fake-data handling.
            mask_match: true

    report:
      output_dir: .datacloak-output
      formats:
        - json
        - markdown
      include_snippets: true
      max_snippet_chars: 160
      write_effective_config: true

    policies:
      allow: []
      overrides: []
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
