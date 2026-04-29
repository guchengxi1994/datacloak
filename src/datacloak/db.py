from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.engine.url import make_url
from sqlalchemy.exc import SQLAlchemyError

from . import __version__
from .config import ConfigError, resolve_database_target
from .detectors import build_resource_report
from .models import ContentChunk, ReportSummary, ScanReport, SkippedItem


WRITE_PREFIXES = {
    "alter",
    "attach",
    "comment",
    "create",
    "delete",
    "detach",
    "drop",
    "grant",
    "insert",
    "merge",
    "replace",
    "revoke",
    "truncate",
    "update",
    "upsert",
    "vacuum",
}

SYSTEM_SCHEMAS = {
    "postgresql": {"information_schema", "pg_catalog", "pg_toast"},
    "mysql": {"information_schema", "mysql", "performance_schema", "sys"},
    "mariadb": {"information_schema", "mysql", "performance_schema", "sys"},
    "sqlite": {"temp"},
}


class DatabaseSafetyError(RuntimeError):
    pass


def scan_database(
    config: dict[str, Any],
    config_path: Path | None,
    source_name: str,
    dsn_override: str | None = None,
    scan_mode_override: str | None = None,
) -> ScanReport:
    target = resolve_database_target(config, target_name=source_name, dsn_override=dsn_override)
    if not target["enabled"]:
        raise ConfigError(f"Database target '{source_name}' is disabled in the config.")

    scan_mode = scan_mode_override or target["scan_mode"]
    scan_mode = str(scan_mode).strip().lower()
    if scan_mode != "schema_only":
        raise ConfigError(
            "Only database scan_mode='schema_only' is implemented in the current build."
        )

    if target["sample_rows"] and not target["allow_sample_data"]:
        raise ConfigError(
            f"Database target '{source_name}' sets sample_rows > 0 while allow_sample_data is false."
        )

    url = make_url(target["dsn"])
    dialect_name = url.get_backend_name()
    _validate_sqlite_safety(url, target)

    engine = _create_engine(
        target["dsn"],
        dialect_name,
        target["safety"]["connect_timeout_seconds"],
    )
    _install_write_guard(engine)

    skipped: list[SkippedItem] = []
    file_reports = []
    summary = ReportSummary(unit_label="tables")
    metadata: dict[str, Any] = {
        "db_target": target["name"],
        "db_dialect": dialect_name,
        "db_scan_mode": scan_mode,
        "read_only_required": target["safety"]["read_only_required"],
        "fail_if_not_read_only": target["safety"]["fail_if_not_read_only"],
    }

    try:
        with engine.connect() as connection:
            read_only_state = _enforce_and_verify_read_only(connection, dialect_name, target)
            metadata["read_only_enforced"] = read_only_state["enforced"]
            metadata["read_only_verified"] = read_only_state["verified"]
            if read_only_state["note"]:
                metadata["read_only_note"] = read_only_state["note"]

            inspector = inspect(connection)
            schema_names = _filtered_schemas(inspector.get_schema_names(), dialect_name, target)
            metadata["schemas_scanned"] = ", ".join(schema_names) if schema_names else "(default)"

            for schema_name in schema_names or [None]:
                tables = _filtered_tables(inspector, schema_name, target)
                summary.candidate_files += len(tables)

                for table_name in tables:
                    try:
                        report = _scan_table(
                            inspector=inspector,
                            schema_name=schema_name,
                            table_name=table_name,
                            target=target,
                            config=config,
                        )
                    except SQLAlchemyError as exc:
                        skipped.append(
                            SkippedItem(
                                path=_db_resource_path(target["name"], schema_name, table_name),
                                reason=f"metadata read failed: {exc}",
                            )
                        )
                        continue

                    summary.processed_files += 1
                    if report is None:
                        summary.clean_files += 1
                        continue

                    summary.risky_files += 1
                    summary.total_findings += len(report.findings)
                    summary.risk_distribution[report.risk_level] += 1
                    file_reports.append(report)

    finally:
        engine.dispose()

    summary.skipped_files = len(skipped)
    file_reports.sort(key=lambda item: item.risk_score, reverse=True)

    return ScanReport(
        generated_at=_generated_at(),
        tool_version=__version__,
        targets=[f"database:{target['name']}"],
        config_path=str(config_path) if config_path is not None else None,
        summary=summary,
        scan_kind="database",
        metadata=metadata,
        files=file_reports,
        skipped=skipped,
    )


def _create_engine(dsn: str, dialect_name: str, connect_timeout_seconds: int) -> Engine:
    connect_args: dict[str, Any] = {}
    if dialect_name in {"postgresql", "mysql", "mariadb"}:
        connect_args["connect_timeout"] = connect_timeout_seconds
    elif dialect_name == "sqlite":
        connect_args["timeout"] = connect_timeout_seconds

    return create_engine(
        dsn,
        future=True,
        hide_parameters=True,
        connect_args=connect_args,
    )


def _install_write_guard(engine: Engine) -> None:
    @event.listens_for(engine, "before_cursor_execute")
    def _before_cursor_execute(
        conn: Connection,
        cursor: Any,
        statement: str,
        parameters: Any,
        context: Any,
        executemany: bool,
    ) -> None:
        first_token = _first_sql_token(statement)
        if first_token in WRITE_PREFIXES:
            raise DatabaseSafetyError(
                f"Blocked write-like SQL statement while scanning in read-only mode: {first_token}"
            )


def _first_sql_token(statement: str) -> str:
    cleaned = statement.lstrip().lstrip("(")
    while cleaned.startswith("/*"):
        end = cleaned.find("*/")
        if end == -1:
            break
        cleaned = cleaned[end + 2 :].lstrip()
    return cleaned.split(None, 1)[0].strip().lower() if cleaned else ""


def _validate_sqlite_safety(url: Any, target: dict[str, Any]) -> None:
    if url.get_backend_name() != "sqlite":
        return

    database = url.database or ""
    if database in {"", ":memory:"} and target["safety"]["read_only_required"]:
        raise ConfigError(
            f"SQLite target '{target['name']}' must point to an existing on-disk database when read_only_required is true."
        )

    sqlite_path = Path(database)
    if not sqlite_path.is_absolute():
        sqlite_path = (Path.cwd() / sqlite_path).resolve()
    if target["safety"]["read_only_required"] and not sqlite_path.exists():
        raise ConfigError(
            f"SQLite database file does not exist: {sqlite_path}. Refusing to create a new file in read-only mode."
        )


def _enforce_and_verify_read_only(
    connection: Connection,
    dialect_name: str,
    target: dict[str, Any],
) -> dict[str, Any]:
    enforced = False
    verified = False
    note = ""

    if dialect_name == "postgresql":
        connection.exec_driver_sql("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
        enforced = True
        verified = _scalar_text(connection, "SHOW default_transaction_read_only") in {"on", "true"}
    elif dialect_name in {"mysql", "mariadb"}:
        connection.exec_driver_sql("SET SESSION TRANSACTION READ ONLY")
        enforced = True
        verified = _verify_mysql_read_only(connection)
    elif dialect_name == "sqlite":
        connection.exec_driver_sql("PRAGMA query_only = ON")
        enforced = True
        verified = str(_scalar_text(connection, "PRAGMA query_only")) in {"1", "true"}
    else:
        note = f"Dialect '{dialect_name}' does not have an implemented read-only session verifier in this build."
        if target["safety"]["read_only_required"]:
            raise DatabaseSafetyError(note)

    if (
        target["safety"]["read_only_required"]
        and target["safety"]["fail_if_not_read_only"]
        and not verified
    ):
        raise DatabaseSafetyError(
            f"Failed to verify read-only state for database target '{target['name']}'."
        )

    return {
        "enforced": enforced,
        "verified": verified,
        "note": note,
    }


def _verify_mysql_read_only(connection: Connection) -> bool:
    for sql in (
        "SELECT @@session.transaction_read_only",
        "SELECT @@session.tx_read_only",
    ):
        try:
            return str(_scalar_text(connection, sql)) in {"1", "on", "true"}
        except SQLAlchemyError:
            continue
    return False


def _scalar_text(connection: Connection, sql: str) -> str:
    return str(connection.execute(text(sql)).scalar() or "").strip().lower()


def _filtered_schemas(
    schema_names: list[str],
    dialect_name: str,
    target: dict[str, Any],
) -> list[str]:
    include = target["scope"]["include_schemas"]
    exclude = set(target["scope"]["exclude_schemas"])
    system = SYSTEM_SCHEMAS.get(dialect_name, set())

    filtered: list[str] = []
    for schema_name in schema_names:
        lowered = schema_name.lower()
        if lowered in system and not _matches_any(lowered, include):
            continue
        if _matches_any(lowered, list(exclude)):
            continue
        if include and not _matches_any(lowered, include):
            continue
        filtered.append(schema_name)

    if dialect_name == "sqlite" and not filtered:
        return ["main"]
    return filtered


def _filtered_tables(
    inspector: Any,
    schema_name: str | None,
    target: dict[str, Any],
) -> list[str]:
    include = target["scope"]["include_tables"]
    exclude = target["scope"]["exclude_tables"]

    table_names = inspector.get_table_names(schema=schema_name)
    filtered: list[str] = []
    for table_name in table_names:
        lowered = table_name.lower()
        qualified = _qualified_table_name(schema_name, table_name).lower()
        if lowered.startswith("sqlite_"):
            continue
        if _matches_any(qualified, exclude) or _matches_any(lowered, exclude):
            continue
        if include and not (_matches_any(qualified, include) or _matches_any(lowered, include)):
            continue
        filtered.append(table_name)
    return filtered


def _scan_table(
    inspector: Any,
    schema_name: str | None,
    table_name: str,
    target: dict[str, Any],
    config: dict[str, Any],
):
    columns = inspector.get_columns(table_name, schema=schema_name)
    pk = inspector.get_pk_constraint(table_name, schema=schema_name) or {}
    fks = inspector.get_foreign_keys(table_name, schema=schema_name) or []
    indexes = inspector.get_indexes(table_name, schema=schema_name) or []
    try:
        unique_constraints = inspector.get_unique_constraints(table_name, schema=schema_name) or []
    except NotImplementedError:
        unique_constraints = []

    column_unique_names = {
        column_name.lower()
        for constraint in unique_constraints
        if len(constraint.get("column_names") or []) == 1
        for column_name in constraint["column_names"]
        if column_name
    }

    chunks: list[ContentChunk] = []
    warnings: list[str] = []
    qualified_table = _qualified_table_name(schema_name, table_name)
    chunks.append(
        ContentChunk(
            text=f"table_name={qualified_table}",
            source_kind="table",
            line=1,
            key_path=qualified_table,
        )
    )

    line_number = 2
    for column in columns:
        column_name = str(column["name"])
        column_path = _qualified_column_name(schema_name, table_name, column_name)
        if not _column_in_scope(column_path, column_name, target):
            continue

        primary_key = column_name in (pk.get("constrained_columns") or [])
        unique = column_name.lower() in column_unique_names
        chunks.append(
            ContentChunk(
                text=(
                    f"column_name={column_name} "
                    f"type={column.get('type')} "
                    f"nullable={column.get('nullable')} "
                    f"primary_key={primary_key} "
                    f"unique={unique}"
                ),
                source_kind="column",
                line=line_number,
                block=qualified_table,
                key_path=column_path,
            )
        )
        line_number += 1

    for foreign_key in fks:
        local_cols = ",".join(foreign_key.get("constrained_columns") or [])
        remote_schema = foreign_key.get("referred_schema")
        remote_table = foreign_key.get("referred_table")
        remote_cols = ",".join(foreign_key.get("referred_columns") or [])
        chunks.append(
            ContentChunk(
                text=(
                    f"foreign_key={qualified_table}.{local_cols} -> "
                    f"{_qualified_table_name(remote_schema, remote_table)}.{remote_cols}"
                ),
                source_kind="foreign_key",
                line=line_number,
                block=qualified_table,
            )
        )
        line_number += 1

    for index in indexes:
        chunks.append(
            ContentChunk(
                text=(
                    f"index_name={index.get('name')} "
                    f"columns={','.join(index.get('column_names') or [])} "
                    f"unique={index.get('unique', False)}"
                ),
                source_kind="index",
                line=line_number,
                block=qualified_table,
            )
        )
        line_number += 1

    if not chunks:
        warnings.append("no in-scope columns were available after column filters")

    return build_resource_report(
        resource_path=_db_resource_path(target["name"], schema_name, table_name),
        resource_type="database_table",
        chunks=chunks,
        warnings=warnings,
        config=config,
        display_name=table_name,
        scan_context={
            "scan_kind": "database",
            "source_name": target["name"],
        },
    )


def _column_in_scope(column_path: str, column_name: str, target: dict[str, Any]) -> bool:
    include = target["scope"]["include_columns"]
    exclude = target["scope"]["exclude_columns"]
    lowered_path = column_path.lower()
    lowered_name = column_name.lower()

    if _matches_any(lowered_path, exclude) or _matches_any(lowered_name, exclude):
        return False
    if include and not (_matches_any(lowered_path, include) or _matches_any(lowered_name, include)):
        return False
    return True


def _matches_any(value: str, patterns: list[str]) -> bool:
    return any(fnmatch(value, pattern) for pattern in patterns)


def _qualified_table_name(schema_name: str | None, table_name: str | None) -> str:
    if schema_name:
        return f"{schema_name}.{table_name}"
    return str(table_name)


def _qualified_column_name(schema_name: str | None, table_name: str, column_name: str) -> str:
    return f"{_qualified_table_name(schema_name, table_name)}.{column_name}"


def _db_resource_path(source_name: str, schema_name: str | None, table_name: str) -> str:
    schema_part = schema_name or "default"
    return f"db://{source_name}/{schema_part}/{table_name}"


def _generated_at() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
