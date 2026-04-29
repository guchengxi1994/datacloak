# Datacloak

Datacloak is an offline-sensitive-data scanning CLI for local projects and database schema metadata.

Current scope:
- Scan local files and directories with explicit config-driven targets.
- Scan database schema metadata in read-only mode.
- Classify findings by type through a unified `type -> custom_rules -> result` model.
- Output JSON and Markdown reports plus the effective merged config used for a run.

Not implemented yet:
- Database sample-data scanning.
- Fake data copy / fake sqlite generation.
- Presidio / NER integration.

## Install

```bash
uv sync
```

Or with pip:

```bash
pip install -e .
```

## Quick Start

Generate a default config:

```bash
datacloak init-config --output datacloak.yaml
```

Write the full reference template:

```bash
datacloak init-config --output datacloak.full.yaml --full
```

Scan a local directory:

```bash
datacloak scan path --input . --config datacloak.yaml
```

Scan a configured database target:

```bash
datacloak scan db --source local_sqlite --config datacloak.yaml
```

## Config Model

Supported config file formats:
- `.yaml`
- `.yml`
- `.json`
- `.toml`

High-level sections:
- `targets`: where the scanner reads from
- `rules`: how values are classified into finding types
- `report`: output settings
- `policies`: post-detection allow/override handling

The design is now:
- `targets` answer “what should be scanned”
- `rules.types` answer “how should matches be detected”
- `policies` answer “what exceptions or severity adjustments apply after detection”

## Targets

### Path Targets

Path targets live under `targets.paths`.

Example:

```yaml
targets:
  paths:
    - name: default_files
      enabled: true
      include_paths:
        - .
      exclude_paths:
        - .git
        - .venv
      include_extensions:
        - .yaml
        - .json
        - .py
      include_file_patterns:
        - .env
        - .env.*
      max_file_size_mb: 20
      follow_symlinks: false
```

### Database Targets

Database targets live under `targets.databases`.

Example:

```yaml
targets:
  databases:
    - name: prod_pg
      enabled: true
      dialect: postgresql
      dsn_env: PROD_PG_DSN
      scan_mode: schema_only
      sample_rows: 0
      allow_sample_data: false
      scope:
        include_schemas:
          - public
        exclude_schemas:
          - audit
        include_tables:
          - users
          - orders
          - customer_*
        exclude_tables:
          - tmp_*
        include_columns: []
        exclude_columns:
          - public.audit_log.*
      safety:
        read_only_required: true
        fail_if_not_read_only: true
        connect_timeout_seconds: 5
```

This separation is intentional:
- target config owns DSN, schema/table/column scope, and read-only safety
- rule config owns detection logic

## Rules

All detection logic is defined in `rules.types`.

Each type has this shape:

```yaml
rules:
  types:
    api_key:
      custom_rules:
        key_patterns:
          - api_key
          - access_key
          - client_secret
        value_patterns:
          - 'AKIA[0-9A-Z]{16}'
        min_entropy: 3.8
        min_length: 20
        scopes:
          - content
      result:
        category: secret
        severity: high
        confidence: 0.96
        reason: Type '{finding_type}' matched a possible API key at {location}.
        suggestion: Rotate the credential if it is real and replace it with a placeholder.
        mask_match: true
```

### `custom_rules`

Supported fields:
- `key_patterns`: token-aware key/path matching with optional glob syntax
- `value_patterns`: regex patterns for the value or content
- `path_patterns`: glob patterns for resource paths
- `filename_patterns`: glob patterns for file names
- `content_patterns`: simple lowercase substring checks
- `ignore_values`: glob patterns for known placeholders or safe example values
- `validators`: built-in validators such as `weak_password`
- `validator_options`: per-validator options such as weak-password dictionary and thresholds
- `scopes`: `path`, `filename`, `content`, `file_content`, `db_schema`
- `resource_types`: optional filter by extracted resource type
- `target_names`: optional filter by configured target name
- `min_entropy`: optional entropy threshold
- `min_length`: optional token length threshold for entropy checks

### `result`

Supported fields:
- `category`
- `severity`
- `confidence`
- `reason`
- `suggestion`
- `mask_match`

### Example Types

```yaml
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
              - password
              - admin123
        ignore_values:
          - ${*}
          - '***'
          - <secret>
        scopes:
          - content
      result:
        category: secret
        severity: high
        confidence: 0.92

    api_key:
      custom_rules:
        key_patterns:
          - api_key
          - access_key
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

    db_sensitive_column:
      custom_rules:
        key_patterns:
          - email
          - mobile
          - phone
          - salary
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
```

`weak_password` currently checks:
- common-password dictionary hits
- short numeric-only passwords
- repeated-character passwords
- simple sequence and keyboard patterns
- low entropy
- nearby user-related context such as `username`, `email`, `mobile`, `account`, `name`

## Policies

Policies are post-detection filters and adjustments.

```yaml
policies:
  allow:
    - name: ignore_test_email
      types:
        - pii_email
      path_patterns:
        - '*fixtures*'
      match_patterns:
        - '@qq\\.com$'

  overrides:
    - name: upgrade_prod_api_keys
      types:
        - api_key
      target_names:
        - default_files
      path_patterns:
        - '*release*'
      action: upgrade
```

`allow` suppresses matched findings entirely.

`overrides` can:
- `ignore`
- `downgrade`
- `upgrade`
- `replace_severity`
- `replace_reason`
- `replace_suggestion`

## Database Scanning

Database scanning currently supports:
- `schema_only` mode only
- named targets from `targets.databases`
- schema/table/column filtering through `scope`
- read-only enforcement and verification through `safety`

Recommended first-wave dialects:
- `sqlite`
- `postgresql`
- `mysql`
- `mariadb`

`mssql` or other dialects are not blocked at config level, but this build does not implement read-only session verification for them. If `read_only_required: true`, the scan will refuse to continue.

Run a schema scan:

```bash
datacloak scan db --source prod_pg --config datacloak.yaml
```

Override the DSN for a one-off run:

```bash
datacloak scan db \
  --source prod_pg \
  --config datacloak.yaml \
  --dsn postgresql+psycopg://readonly:***@db.example/app
```

## Read-Only Safety Model

The strongest guarantee still comes from the database account you provide.

Current implementation layers:
1. Target safety config
   - `read_only_required: true`
   - `fail_if_not_read_only: true`
2. Read-only session setup
   - PostgreSQL: session transaction read-only
   - MySQL/MariaDB: session transaction read-only
   - SQLite: `PRAGMA query_only = ON`
3. Session verification
4. SQL write guard in the SQLAlchemy event layer

Important limit:
- If the supplied account has write permissions, Datacloak cannot guarantee that the account is inherently read-only.

## Output

Each run creates a timestamped output directory under `report.output_dir`.

Current artifacts:
- `effective-config.yaml`
- `report.json`
- `report.md`

Report content includes:
- targets and scan kind
- summary counts
- risk distribution
- risky file/table entries
- finding details with finding type, category, severity, reason, suggestion, and evidence preview
- database scan metadata such as target name, dialect, scan mode, and read-only verification state

## Command Summary

```bash
datacloak init-config --output datacloak.yaml
datacloak init-config --output datacloak.full.yaml --full
datacloak scan path --input . --config datacloak.yaml
datacloak scan db --source local_sqlite --config datacloak.yaml
```
