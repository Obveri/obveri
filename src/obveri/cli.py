"""Obveri query, admission, MCP, and bounded run CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .candidate import CandidateChangedError, candidate_digest, git_worktree_root
from .cockpit_server import serve_cockpit
from .doctor import collect_doctor_report
from .formatters import (
    format_doctor,
    format_init,
    format_inspect,
    format_list,
    format_preflight,
)
from .mcp_server import mcp_client_config, serve_stdio
from .paths import REGISTRY_ENV_VAR, resolve_registry_path
from .preflight import preflight_scope
from .registry import Registry, RegistryUnavailable, TERMINAL_STATES
from .run import run_command


class CliUsageError(ValueError):
    """Command-line arguments do not satisfy the public CLI contract."""


class StructuredArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise CliUsageError(message)

    def parse_args(self, args=None, namespace=None):
        raw_args = list(sys.argv[1:] if args is None else args)
        parsed = super().parse_args(raw_args, namespace)
        command = getattr(parsed, "command", None)
        if command in ("doctor", "init", "list", "inspect", "preflight", "run", "mcp", "ui"):
            cmd_index = raw_args.index(command)
            global_registry = "--registry" in raw_args[:cmd_index]
            end_index = (
                raw_args.index("--")
                if command == "run" and "--" in raw_args[cmd_index + 1 :]
                else len(raw_args)
            )
            local_registry = "--registry" in raw_args[cmd_index + 1 : end_index]
            if global_registry and local_registry:
                self.error(f"global and {command}-local --registry may not both be supplied")
        if command == "run":
            run_index = raw_args.index("run")
            if "--" not in raw_args[run_index + 1 :]:
                self.error("run requires a literal -- before COMMAND")
        if (
            command == "run"
            and parsed.child_argv
            and parsed.child_argv[0] == "--"
        ):
            parsed.child_argv = parsed.child_argv[1:]
        return parsed


def _print(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _emit(value: Any, *, output_format: str, formatter) -> None:
    if output_format == "table":
        print(formatter(value))
    else:
        _print(value)


def _add_format_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default=argparse.SUPPRESS,
        help="Output format: json (default) or human-readable table",
    )


def build_parser(*, prog: str = "obveri") -> argparse.ArgumentParser:
    parser = StructuredArgumentParser(
        prog=prog, description="Obveri Resource Continuity Plane"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("--registry", help="Path to the local SQLite registry")
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format: json (default) or human-readable table",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    doctor_parser = subparsers.add_parser(
        "doctor", help="Run read-only environment diagnostics"
    )
    doctor_parser.add_argument(
        "--registry",
        default=argparse.SUPPRESS,
        help="Optional registry path to validate without opening it",
    )
    doctor_parser.add_argument(
        "--state-dir",
        help="Optional broker state directory to validate without creating it",
    )
    doctor_parser.add_argument(
        "--receipt-dir",
        help="Optional receipt directory to validate without creating it",
    )
    _add_format_flag(doctor_parser)

    init_parser = subparsers.add_parser(
        "init", help="Initialize or verify a local SQLite registry"
    )
    init_parser.add_argument(
        "--registry",
        default=argparse.SUPPRESS,
        help="Optional explicit local registry path (defaults to OS-local Obveri path)",
    )
    _add_format_flag(init_parser)

    list_parser = subparsers.add_parser("list", help="List durable resource leases")
    list_parser.add_argument("--registry", default=argparse.SUPPRESS)
    _add_format_flag(list_parser)

    inspect_parser = subparsers.add_parser(
        "inspect", help="Inspect one lease and its evidence"
    )
    inspect_parser.add_argument("lease_id")
    inspect_parser.add_argument("--registry", default=argparse.SUPPRESS)
    _add_format_flag(inspect_parser)

    preflight_parser = subparsers.add_parser(
        "preflight", help="Check a project/worktree/port scope"
    )
    preflight_parser.add_argument("--project", required=True)
    preflight_parser.add_argument("--worktree")
    preflight_parser.add_argument(
        "--candidate",
        default="auto",
        help="64-hex candidate SHA-256 digest, or 'auto' (default) to hash the Git worktree",
    )
    preflight_parser.add_argument("--port", action="append", type=int, default=[])
    preflight_parser.add_argument("--registry", default=argparse.SUPPRESS)
    _add_format_flag(preflight_parser)

    mcp_parser = subparsers.add_parser(
        "mcp", help="Run the read-only/admission MCP server over stdio"
    )
    mcp_parser.add_argument(
        "--registry",
        default=argparse.SUPPRESS,
        help="Optional default local registry path for MCP tool calls",
    )
    mcp_parser.add_argument(
        "--print-config",
        action="store_true",
        help="Print a ready-to-paste MCP client configuration snippet and exit",
    )

    ui_parser = subparsers.add_parser(
        "ui", help="Launch the live local Black Box Cockpit UI (loopback, read-only & preflight)"
    )
    ui_parser.add_argument(
        "--registry",
        default=argparse.SUPPRESS,
        help="Optional explicit local registry path (defaults to OBVERI_REGISTRY or OS-local path)",
    )
    ui_parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1)")
    ui_parser.add_argument("--port", type=int, default=8799, help="Local TCP port (default 8799)")
    ui_parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the browser",
    )

    run_parser = subparsers.add_parser(
        "run", help="Run one direct executable with authoritative lifecycle evidence"
    )
    run_parser.add_argument("--registry", default=argparse.SUPPRESS)
    run_parser.add_argument("--runtime-root")
    run_parser.add_argument("--result-jsonl")
    run_parser.add_argument("--port", action="append", type=int, default=[])
    run_parser.add_argument("--actor", default="agent:obveri-run")
    run_parser.add_argument("--session")
    run_parser.add_argument("--client-id")
    run_parser.add_argument("--template-id")
    run_parser.add_argument(
        "--workload-category",
        choices=("short", "server", "nonzero", "interrupt", "concurrent"),
    )
    run_parser.add_argument("--concurrency-scenario")
    run_parser.add_argument("--cleanup-observe-seconds", default="0")
    run_parser.add_argument("child_argv", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None, *, prog: str = "obveri") -> int:
    parser = build_parser(prog=prog)
    try:
        arguments = parser.parse_args(argv)
        output_format = getattr(arguments, "format", "json")

        if arguments.command == "doctor":
            report = collect_doctor_report(
                registry_path=arguments.registry,
                state_directory=arguments.state_dir,
                receipt_directory=arguments.receipt_dir,
            )
            _emit(report, output_format=output_format, formatter=format_doctor)
            return 0 if report["ok"] else 2

        if arguments.command == "run":
            return run_command(arguments)

        if arguments.command == "mcp":
            if arguments.print_config:
                _print(mcp_client_config(registry_path=arguments.registry))
                return 0
            return serve_stdio(default_registry=arguments.registry)

        if arguments.command == "ui":
            return serve_cockpit(
                registry_path=arguments.registry,
                host=arguments.host,
                port=arguments.port,
                open_browser=not arguments.no_open,
            )

        if arguments.command == "init":
            registry_path, _ = resolve_registry_path(
                arguments.registry, require_existing_when_default=False
            )
            existed = registry_path.exists()
            with Registry.open(registry_path) as registry:
                registry.verify_audit_chain()
                leases = registry.list_leases()
            payload = {
                "ok": True,
                "created": not existed,
                "registry_path": str(registry_path),
                "lease_count": len(leases),
            }
            _emit(payload, output_format=output_format, formatter=format_init)
            return 0

        if arguments.registry is None and not (os.environ.get(REGISTRY_ENV_VAR) or "").strip():
            raise CliUsageError(
                "--registry is required for this command (or set OBVERI_REGISTRY after `obveri init`)"
            )
        registry_path, _ = resolve_registry_path(
            arguments.registry,
            require_existing_when_default=True,
            allow_os_default=False,
        )
        with Registry.open(registry_path) as registry:
            registry.verify_audit_chain()
            if arguments.command == "list":
                leases = registry.list_leases()
                payload = {
                    "summary": {
                        "total": len(leases),
                        "blocking": sum(
                            1
                            for lease in leases
                            if lease["state"] not in TERMINAL_STATES
                        ),
                    },
                    "leases": leases,
                }
                _emit(payload, output_format=output_format, formatter=format_list)
                return 0
            if arguments.command == "inspect":
                lease = registry.get_lease(arguments.lease_id)
                payload = {
                    "lease": lease,
                    "observations": registry.list_observations(arguments.lease_id),
                    "audit": registry.list_audit_events(arguments.lease_id),
                }
                _emit(payload, output_format=output_format, formatter=format_inspect)
                return 0

            worktree_path = arguments.worktree
            raw_candidate = arguments.candidate
            if raw_candidate is None or raw_candidate.lower() == "auto":
                target = worktree_path or arguments.project
                resolved_root = git_worktree_root(target)
                resolved_candidate = candidate_digest(resolved_root)
                if worktree_path is None:
                    worktree_path = str(resolved_root)
            else:
                resolved_candidate = raw_candidate

            result = preflight_scope(
                registry,
                project_path=arguments.project,
                worktree_path=worktree_path,
                candidate_digest=resolved_candidate,
                ports=arguments.port,
            )
            _emit(result, output_format=output_format, formatter=format_preflight)
            return 0 if result["allowed"] else 2
    except CliUsageError as exc:
        print(
            json.dumps(
                {"error": str(exc), "code": "USAGE_ERROR", "allowed": False},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1
    except (RegistryUnavailable, CandidateChangedError, KeyError, ValueError, RuntimeError, OSError) as exc:
        print(
            json.dumps(
                {"error": str(exc), "code": "RUNTIME_ERROR", "allowed": False},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
