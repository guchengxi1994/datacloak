# Datacloak

Datacloak is an offline-sensitive-data scanning CLI for local projects and database schema metadata.

Current scope:
- Scan local files and directories with explicit config-driven rules.
- Let users generate and edit a starter config with built-in example/default rules.
- Scan database schema metadata in read-only mode.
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

This writes the simplified YAML template. It explicitly lists the active default detection rules, so users can see what is enabled without guessing.

If you want the full reference template with built-in defaults and advanced examples:

```bash
datacloak init-config --output datacloak.full.yaml --full
```

Scan a local directory with the generated config:

```bash
datacloak scan path --input . --config datacloak.yaml
```

Runtime behavior:
- without `--config`, Datacloak uses only built-in operational defaults and no detection rules
- with `--config`, detection rules come from the config file itself
- if a config file defines no rules, the scan produces no findings
- non-rule operational defaults such as report and scan defaults are still filled in by the application

## Config Model

The config file is intended to be project-local and user-overridable.

Supported config file formats:
- `.yaml`
- `.yml`
- `.json`
- `.toml`

High-level sections:
- `scan`: file discovery scope
- `rules`: sensitive-key, regex, keyword, and entropy rules
- `report`: report output settings
- `database`: named database sources
- `allowlists`: explicit suppressions/exceptions after a match is found
- `overrides`: source-specific finding policy changes after a match is found

Datacloak ships with a starter ruleset in the generated templates, but runtime detection is config-driven. Users can define their own regex rules without editing Python code.

Template guidance:
- `init-config` writes a simplified template by default
- `init-config --full` writes the advanced reference template
- the simplified template explicitly includes active default detection rules
- the application may still fill non-rule defaults such as scan/report defaults

## File Scanning

Example:

```bash
datacloak scan path --input . --config datacloak.yaml
```

You can also override output behavior from the CLI:

```bash
datacloak scan path \
  --input . \
  --config datacloak.yaml \
  --output-dir .datacloak-output-local \
  --formats json markdown
```

Current file/data-source coverage:
- `.env`, `.env.*`
- `.json`, `.yaml`, `.yml`, `.toml`, `.ini`, `.properties`
- `.py`, `.js`, `.ts`, `.java`, `.go`, `.md`, `.txt`, `.csv`
- `.docx`
- `.pdf`

Current rule types:
- path keyword match
- filename keyword match
- sensitive key match
- regex match
- high-entropy token detection

Current default posture:
- default built-in rules should favor precision over broad keyword hits
- generic content keyword scanning is supported by the engine, but it is not enabled in the built-in defaults
- for real deployments, prefer structured regex rules and key-based rules over plain keyword presence

### Config-Driven Regex Rules

Regex rules are defined in `rules.regexes`.

Supported fields:
- `name`: stable rule name
- `pattern`: regex pattern
- `severity`: `low` / `medium` / `high` / `critical`
- `category`: report category such as `pii`, `secret`, `token`
- `ignore_case`: whether to compile with case-insensitive matching
- `enabled`: whether the rule is active
- `scopes`: where the regex should apply
- `resource_types`: optional filter by extracted resource type
- `db_sources`: optional filter by configured database source name
- `reason`: optional custom report message template
- `suggestion`: optional custom remediation template
- `confidence`: optional confidence value between `0.0` and `1.0`

Supported regex scopes:
- `path`: match against the resource path
- `filename`: match against the file name
- `content`: match against all extracted content
- `file_content`: match only file-based extracted content
- `db_schema`: match only database schema metadata content

If a regex cannot be compiled, Datacloak fails fast during config loading.

Example:

```yaml
rules:
  regexes:
    - name: internal_service_token
      pattern: "SVC_[A-Z0-9]{12}"
      severity: high
      category: secret
      ignore_case: false
      enabled: true
      scopes:
        - file_content
      resource_types:
        - env
        - config
      db_sources: []
      reason: "Rule '{rule_name}' matched a service token in {resource_type} content at {location}."
      suggestion: "Replace the real token with a placeholder and rotate it if it is still active."
      confidence: 0.98

    - name: payroll_column_name
      pattern: "salary|bank_card|id_card"
      severity: medium
      category: pii
      ignore_case: true
      enabled: true
      scopes:
        - db_schema
      resource_types:
        - database_table
      db_sources:
        - prod_pg
      reason: "Rule '{rule_name}' marked database schema content from source '{source_name}' at {location}."
      suggestion: "Review whether this table or column needs stricter access control or masking."
      confidence: 0.8
```

### Global Rules, Allowlists, and Source Overrides

The intended detection model is:
- `rules.regexes`: global detection rules
- `allowlists`: explicit exceptions that suppress a finding entirely
- `overrides`: source-aware policy changes such as `ignore`, `downgrade`, `upgrade`, or `replace_severity`

This is useful when you want a common baseline plus source-specific special handling.

Example intent:
- globally, every email address is sensitive
- for one specific scan source, selected matches should be ignored or downgraded

Allowlist entries support these filters:
- `rule_ids`
- `categories`
- `match_patterns`
- `resource_types`
- `db_sources`
- `path_sources`
- `path_patterns`
- `key_paths`
- `scopes`

Override entries are grouped by source name:
- `overrides.path_sources`
- `overrides.database_sources`

Special source key behavior:
- `path_sources.default`: shared baseline for path scans
- `database_sources.default`: shared baseline for all database scans
- `database_sources.<source_name>`: extra rules only for that configured DB source

Override actions:
- `ignore`
- `downgrade`
- `upgrade`
- `replace_severity`
- `replace_reason`
- `replace_suggestion`

Example 1: global email detection plus a QQ-mail exception in path scanning.

```yaml
allowlists:
  - name: ignore_test_qq_mail
    rule_ids:
      - regex:email_address
    match_patterns:
      - "@qq\\.com$"
    path_sources:
      - default
    path_patterns:
      - "*fixtures*"
      - "*mock*"
```

Example 2: schema-only DB scan with a global email-column rule, plus a source-specific exception.

```yaml
rules:
  regexes:
    - name: email_column_name
      pattern: "column_name=[A-Za-z_]*email[A-Za-z_]*"
      severity: medium
      category: pii
      ignore_case: true
      enabled: true
      scopes:
        - db_schema
      resource_types:
        - database_table
      db_sources:
        - analytics_db
      reason: "Rule '{rule_name}' matched DB schema content from source '{source_name}' at {location}."
      suggestion: "Review whether the column needs masking or stricter access control."
      confidence: 0.8

overrides:
  database_sources:
    default:
      rule_overrides:
        - name: baseline_db_email_columns
          rule_ids:
            - regex:email_column_name
          action: downgrade
          reason: "Email-like schema content is tracked as a baseline DB risk at {location}."
    analytics_db:
      rule_overrides:
        - name: ignore_qq_email_column
          rule_ids:
            - regex:email_column_name
          match_patterns:
            - "^column_name=qq_email$"
          action: ignore
```

Current limitation:
- the implemented DB scanner is still `schema_only`
- DB allowlists and overrides currently apply to schema metadata findings, not row-value scanning
- the same config model can later be reused when sample-data scanning is added

## Database Scanning

Database scanning currently supports:
- `schema_only` mode only
- named sources from `database.sources`
- schema/table/column filtering
- read-only enforcement and verification for supported dialects

Recommended first-wave dialects:
- `sqlite`
- `postgresql`
- `mysql` / `mariadb`

`mssql` or other dialects are not blocked at config level, but this build does not implement read-only session verification for them. If `read_only_required: true`, the scan will refuse to continue.

### Why the config needs database sources

Database scan scope should be explicit. A source definition lets you:
- keep multiple DSNs in one config
- choose one source at runtime with `--source`
- restrict scan scope by schema/table/column
- require read-only mode before the scan begins

### Example database config

```yaml
database:
  sources:
    - name: prod_pg
      enabled: true
      dialect: postgresql
      dsn_env: PROD_PG_DSN
      scan_mode: schema_only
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
      sample_rows: 0
      allow_sample_data: false
      read_only_required: true
      fail_if_not_read_only: true
      connect_timeout_seconds: 5
```

Run a schema scan:

```bash
datacloak scan db --source prod_pg --config datacloak.yaml
```

Or override the DSN for a one-off run:

```bash
datacloak scan db \
  --source prod_pg \
  --config datacloak.yaml \
  --dsn postgresql+psycopg://readonly:***@db.example/app
```

### Scope control

Database scanning does not need to be all-or-nothing.

Supported scope controls:
- all tables in the selected source when no include filters are set
- `include_schemas` / `exclude_schemas`
- `include_tables` / `exclude_tables`
- `include_columns` / `exclude_columns`

Matching behavior:
- schema filters match schema names
- table filters match either `table_name` or `schema.table_name`
- column filters match either `column_name` or `schema.table.column`
- `fnmatch` patterns such as `customer_*` are supported for tables and columns

## Read-Only Safety Model

Datacloak is designed to avoid modifying the source database, but the strongest guarantee still comes from the database account you provide.

The current implementation uses multiple layers:

1. Read-only source config
   - `read_only_required: true`
   - `fail_if_not_read_only: true`
2. Read-only session setup
   - PostgreSQL: session transaction read-only
   - MySQL/MariaDB: session transaction read-only
   - SQLite: `PRAGMA query_only = ON`
3. Session verification
   - the scan refuses to continue if read-only verification fails and `fail_if_not_read_only` is enabled
4. SQL write guard
   - write-like SQL such as `INSERT`, `UPDATE`, `DELETE`, `ALTER`, `DROP`, `CREATE`, `TRUNCATE` is blocked in the SQLAlchemy event layer

Important limits:
- If the supplied account has write permissions, Datacloak cannot make a legal guarantee that the account is inherently read-only.
- For the strongest operational safety, use a read-only account, a read replica, or a snapshot/export instead of the primary writable database.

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
- finding details with rule id, category, severity, reason, suggestion, and evidence preview
- database scan metadata such as source name, dialect, scan mode, and read-only verification state

## Command Summary

```bash
datacloak init-config --output datacloak.yaml
datacloak init-config --output datacloak.full.yaml --full
datacloak scan path --input . --config datacloak.yaml
datacloak scan db --source local_sqlite --config datacloak.yaml
```
