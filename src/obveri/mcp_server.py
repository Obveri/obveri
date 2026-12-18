"""Zero-dependency Model Context Protocol (MCP) stdio server for Obveri.

Exposes read-only diagnostics, candidate hashing, registry inspection, and
admission preflight over JSON-RPC 2.0 on newline-delimited stdin/stdout.
Lifecycle mutations and broker termination are intentionally NOT exposed here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .candidate import CandidateChangedError, candidate_digest, git_worktree_root
from .doctor import collect_doctor_report
from .paths import resolve_registry_path
from .preflight import preflight_scope
from .registry import Registry, RegistryUnavailable, TERMINAL_STATES
from .strict_json import loads_strict

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_LINE_BYTES = 1_048_576  # 1 MiB per JSON-RPC frame


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "obveri_doctor",
        "description": (
            "Run read-only Obveri environment and local-path diagnostics "
            "without creating or opening any registry storage."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "registry_path": {
                    "type": "string",
                    "description": "Optional local SQLite registry path to validate without opening.",
                },
                "state_directory": {
                    "type": "string",
                    "description": "Optional local broker state directory to validate.",
                },
                "receipt_directory": {
                    "type": "string",
                    "description": "Optional local receipt directory to validate.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "obveri_candidate_digest",
        "description": (
            "Derive the deterministic Obveri candidate SHA-256 digest for a Git worktree "
            "(read-only; hashes tracked and non-ignored untracked files)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory path inside the target Git worktree.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "obveri_list",
        "description": (
            "List durable Obveri resource leases and blocking counts from a verified local registry. "
            "Fails closed if the registry does not exist unless allow_init is true."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "registry_path": {
                    "type": "string",
                    "description": "Optional explicit path to a local SQLite registry.",
                },
                "allow_init": {
                    "type": "boolean",
                    "description": "Set true to allow initializing a missing registry database (default false).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "obveri_inspect",
        "description": (
            "Inspect one Obveri resource lease together with its OS observations "
            "and hash-chained audit events (never returns ownership tokens)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "lease_id": {
                    "type": "string",
                    "description": "Exact lease_id to inspect.",
                },
                "registry_path": {
                    "type": "string",
                    "description": "Optional explicit path to a local SQLite registry.",
                },
            },
            "required": ["lease_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "obveri_preflight",
        "description": (
            "Run Obveri admission preflight for a project, worktree, candidate digest, and TCP/UDP ports. "
            "Returns ALLOW or BLOCK with structured blocker codes without killing any process."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_path": {
                    "type": "string",
                    "description": "Project path to check for scope collisions.",
                },
                "worktree_path": {
                    "type": "string",
                    "description": "Optional Git worktree path (defaults to project_path when auto-hashing).",
                },
                "candidate_digest": {
                    "type": "string",
                    "description": "64-hex SHA-256 candidate digest, or omit / pass 'auto' to hash the Git worktree.",
                },
                "ports": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "description": "Optional list of local TCP/UDP ports to verify before starting work.",
                },
                "registry_path": {
                    "type": "string",
                    "description": "Optional explicit path to a local SQLite registry.",
                },
                "allow_init": {
                    "type": "boolean",
                    "description": "Set true to allow initializing a missing registry database (default false).",
                },
            },
            "required": ["project_path"],
            "additionalProperties": False,
        },
    },
]


class McpToolError(ValueError):
    """Invalid arguments or fail-closed error raised during an MCP tool call."""


def _check_allowed_keys(args: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(args) - allowed)
    if extra:
        raise McpToolError(f"unexpected argument(s): {', '.join(extra)}")


def _optional_str(args: dict[str, Any], key: str) -> str | None:
    value = args.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise McpToolError(f"'{key}' must be a non-empty string")
    return value.strip()


def _required_str(args: dict[str, Any], key: str) -> str:
    value = _optional_str(args, key)
    if value is None:
        raise McpToolError(f"'{key}' is required")
    return value


def _optional_bool(args: dict[str, Any], key: str, *, default: bool = False) -> bool:
    value = args.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise McpToolError(f"'{key}' must be a boolean")
    return value


def _optional_ports(args: dict[str, Any]) -> list[int]:
    value = args.get("ports")
    if value is None:
        return []
    if not isinstance(value, list):
        raise McpToolError("'ports' must be a list of integers")
    ports: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not (1 <= item <= 65535):
            raise McpToolError("every entry in 'ports' must be an integer between 1 and 65535")
        ports.append(item)
    return ports


def _open_mcp_registry(
    explicit_path: str | None,
    *,
    default_registry: str | None,
    allow_init: bool,
) -> tuple[Path, Registry]:
    chosen = explicit_path if explicit_path is not None else default_registry
    path, _ = resolve_registry_path(
        chosen,
        require_existing_when_default=not allow_init,
    )
    if not allow_init and not path.exists():
        raise RegistryUnavailable(
            f"registry does not exist at {path}; run `obveri init` or pass allow_init=true"
        )
    registry = Registry.open(path)
    try:
        registry.verify_audit_chain()
    except Exception:
        registry.close()
        raise
    return path, registry


def mcp_client_config(registry_path: str | None = None) -> dict[str, Any]:
    """Return a ready-to-paste MCP client configuration snippet."""
    args = ["mcp"]
    if registry_path:
        args.extend(["--registry", registry_path])
    return {
        "mcpServers": {
            "obveri": {
                "command": "obveri",
                "args": args,
            }
        }
    }


class ObveriMcpServer:
    """Stateless JSON-RPC 2.0 handler implementing the Obveri MCP stdio surface."""

    def __init__(self, *, default_registry: str | None = None) -> None:
        self.default_registry = default_registry

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if arguments is None:
            args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            raise McpToolError("tool arguments must be a JSON object")

        if name == "obveri_doctor":
            _check_allowed_keys(args, {"registry_path", "state_directory", "receipt_directory"})
            return collect_doctor_report(
                registry_path=_optional_str(args, "registry_path") or self.default_registry,
                state_directory=_optional_str(args, "state_directory"),
                receipt_directory=_optional_str(args, "receipt_directory"),
            )

        if name == "obveri_candidate_digest":
            _check_allowed_keys(args, {"path"})
            target = _required_str(args, "path")
            root = git_worktree_root(target)
            digest = candidate_digest(root)
            return {
                "worktree_root": str(root),
                "candidate_digest": digest,
            }

        if name == "obveri_list":
            _check_allowed_keys(args, {"registry_path", "allow_init"})
            allow_init = _optional_bool(args, "allow_init", default=False)
            path, registry = _open_mcp_registry(
                _optional_str(args, "registry_path"),
                default_registry=self.default_registry,
                allow_init=allow_init,
            )
            with registry:
                leases = registry.list_leases()
                return {
                    "registry_path": str(path),
                    "summary": {
                        "total": len(leases),
                        "blocking": sum(
                            1 for lease in leases if lease["state"] not in TERMINAL_STATES
                        ),
                    },
                    "leases": leases,
                }

        if name == "obveri_inspect":
            _check_allowed_keys(args, {"lease_id", "registry_path"})
            lease_id = _required_str(args, "lease_id")
            path, registry = _open_mcp_registry(
                _optional_str(args, "registry_path"),
                default_registry=self.default_registry,
                allow_init=False,
            )
            with registry:
                lease = registry.get_lease(lease_id)
                return {
                    "registry_path": str(path),
                    "lease": lease,
                    "observations": registry.list_observations(lease_id),
                    "audit": registry.list_audit_events(lease_id),
                }

        if name == "obveri_preflight":
            _check_allowed_keys(
                args,
                {
                    "project_path",
                    "worktree_path",
                    "candidate_digest",
                    "ports",
                    "registry_path",
                    "allow_init",
                },
            )
            project_path = _required_str(args, "project_path")
            worktree_path = _optional_str(args, "worktree_path")
            raw_candidate = _optional_str(args, "candidate_digest")
            ports = _optional_ports(args)
            allow_init = _optional_bool(args, "allow_init", default=False)
            if raw_candidate is None or raw_candidate.lower() == "auto":
                hash_target = worktree_path or project_path
                resolved_root = git_worktree_root(hash_target)
                resolved_candidate = candidate_digest(resolved_root)
                if worktree_path is None:
                    worktree_path = str(resolved_root)
            else:
                resolved_candidate = raw_candidate
            path, registry = _open_mcp_registry(
                _optional_str(args, "registry_path"),
                default_registry=self.default_registry,
                allow_init=allow_init,
            )
            with registry:
                result = preflight_scope(
                    registry,
                    project_path=project_path,
                    worktree_path=worktree_path,
                    candidate_digest=resolved_candidate,
                    ports=ports,
                )
            return {**result, "registry_path": str(path)}

        raise McpToolError(f"unknown tool: {name}")

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object")

        has_id = "id" in message
        request_id = message.get("id")
        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(request_id if has_id else None, -32600, "Invalid Request: missing method")

        # JSON-RPC notifications (no id) must not produce a response.
        if not has_id:
            return None

        params = message.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return _jsonrpc_error(request_id, -32602, "Invalid params: expected JSON object")

        if method == "initialize":
            return _jsonrpc_result(
                request_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "obveri", "version": __version__},
                },
            )

        if method == "ping":
            return _jsonrpc_result(request_id, {})

        if method == "tools/list":
            return _jsonrpc_result(request_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(request_id, -32602, "Invalid params: 'name' must be a non-empty string")
            tool_args = params.get("arguments")
            try:
                payload = self.call_tool(tool_name, tool_args)
            except (
                McpToolError,
                RegistryUnavailable,
                CandidateChangedError,
                KeyError,
                ValueError,
                RuntimeError,
                OSError,
            ) as exc:
                error_payload = {
                    "ok": False,
                    "error": str(exc),
                    "tool": tool_name,
                }
                return _jsonrpc_result(
                    request_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(error_payload, ensure_ascii=False, indent=2, sort_keys=True),
                            }
                        ],
                        "isError": True,
                    },
                )
            return _jsonrpc_result(
                request_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
                        }
                    ],
                    "isError": False,
                },
            )

        return _jsonrpc_error(request_id, -32601, f"Method not found: {method}")

    def serve_streams(self, stdin: TextIO, stdout: TextIO) -> int:
        while True:
            raw_line = stdin.readline(MAX_LINE_BYTES + 1)
            if raw_line == "":
                return 0
            if len(raw_line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
                # Drain remainder of oversized line so framing stays aligned.
                while raw_line and not raw_line.endswith("\n"):
                    raw_line = stdin.readline(MAX_LINE_BYTES + 1)
                _write_message(
                    stdout,
                    _jsonrpc_error(None, -32600, "Invalid Request: message exceeds maximum frame size"),
                )
                continue
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = loads_strict(stripped)
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
                _write_message(stdout, _jsonrpc_error(None, -32700, f"Parse error: {msg}"))
                continue
            response = self.handle_message(parsed)
            if response is not None:
                _write_message(stdout, response)


def _jsonrpc_result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _jsonrpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _write_message(stdout: TextIO, payload: dict[str, Any]) -> None:
    stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    stdout.flush()


def serve_stdio(*, default_registry: str | None = None) -> int:
    server = ObveriMcpServer(default_registry=default_registry)
    return server.serve_streams(sys.stdin, sys.stdout)
