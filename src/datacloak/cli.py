from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, load_config, write_default_config
from .db import scan_database
from .reporters import render_summary, write_reports
from .scanner import scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="datacloak")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    init_parser = subparsers.add_parser("init-config", help="write a config template file")
    init_parser.add_argument("--output", default="datacloak.yaml")
    init_parser.add_argument("--force", action="store_true")
    init_parser.add_argument(
        "--full",
        action="store_true",
        help="write the full reference template instead of the simplified default template",
    )
    init_parser.set_defaults(handler=_handle_init_config)

    scan_parser = subparsers.add_parser("scan", help="run scans")
    scan_subparsers = scan_parser.add_subparsers(dest="scan_command")

    path_parser = scan_subparsers.add_parser("path", help="scan one or more local paths")
    path_parser.add_argument(
        "--input",
        action="append",
        dest="inputs",
        help="path to scan; repeatable. If omitted, include_paths from config will be used.",
    )
    path_parser.add_argument("--config", help="user config file that overrides the built-in default")
    path_parser.add_argument("--output-dir", help="override report.output_dir from config")
    path_parser.add_argument(
        "--formats",
        nargs="+",
        choices=("json", "markdown"),
        help="override report formats from config",
    )
    path_parser.set_defaults(handler=_handle_scan_path)

    db_parser = scan_subparsers.add_parser("db", help="scan database schema metadata")
    db_parser.add_argument("--source", required=True, help="database target name from config")
    db_parser.add_argument("--config", help="user config file that overrides the built-in default")
    db_parser.add_argument("--dsn", help="override the configured DSN for this run")
    db_parser.add_argument(
        "--scan-mode",
        choices=("schema_only", "sample_data"),
        help="override database scan mode for this run",
    )
    db_parser.add_argument("--output-dir", help="override report.output_dir from config")
    db_parser.add_argument(
        "--formats",
        nargs="+",
        choices=("json", "markdown"),
        help="override report formats from config",
    )
    db_parser.set_defaults(handler=_handle_scan_db)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not hasattr(args, "handler"):
        parser.print_help()
        return 1

    try:
        return int(args.handler(args))
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Runtime error: {exc}", file=sys.stderr)
        return 3


def _handle_init_config(args: argparse.Namespace) -> int:
    destination = write_default_config(args.output, force=args.force, full=bool(args.full))
    template_kind = "Full" if args.full else "Simplified"
    print(f"{template_kind} config written to: {destination}")
    return 0


def _handle_scan_path(args: argparse.Namespace) -> int:
    config, resolved_config_path = load_config(args.config)

    if args.output_dir:
        config["report"]["output_dir"] = str(Path(args.output_dir).expanduser().resolve())
    if args.formats:
        config["report"]["formats"] = list(args.formats)

    report = scan_paths(
        cli_inputs=args.inputs,
        config=config,
        config_path=resolved_config_path,
    )
    output_dir = write_reports(report, config)
    print(render_summary(report, output_dir))
    return 0


def _handle_scan_db(args: argparse.Namespace) -> int:
    config, resolved_config_path = load_config(args.config)

    if args.output_dir:
        config["report"]["output_dir"] = str(Path(args.output_dir).expanduser().resolve())
    if args.formats:
        config["report"]["formats"] = list(args.formats)

    report = scan_database(
        config=config,
        config_path=resolved_config_path,
        source_name=args.source,
        dsn_override=args.dsn,
        scan_mode_override=args.scan_mode,
    )
    output_dir = write_reports(report, config)
    print(render_summary(report, output_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
