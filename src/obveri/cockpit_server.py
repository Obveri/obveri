"""Loopback-only local HTTP server for the live Obveri Black Box Cockpit (`obveri ui`).

Safety properties:
- Loopback hosts only (`127.0.0.1`, `localhost`, `::1`); refuses external bindings.
- Strict route allowlist; never serves arbitrary repository or filesystem files.
- Never silently creates a missing registry database.
- Never kills processes or exposes broker mutations.
- Strict security headers + same-origin check + `loads_strict` JSON parsing on POST.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .candidate import CandidateChangedError, candidate_digest, git_worktree_root
from .cockpit_html import COCKPIT_HTML
from .doctor import collect_doctor_report
from .mcp_server import mcp_client_config
from .paths import resolve_registry_path
from .preflight import preflight_scope
from .registry import Registry, RegistryUnavailable, TERMINAL_STATES
from .strict_json import loads_strict

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_POST_BYTES = 65_536

CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def _assert_loopback(host: str) -> str:
    cleaned = host.strip()
    if cleaned not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"obveri ui refuses non-loopback host {cleaned!r}; use 127.0.0.1, localhost, or ::1"
        )
    return cleaned


def _allowed_origins(port: int) -> set[str]:
    return {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"http://[::1]:{port}",
    }


class CockpitServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        registry_path: Path,
        explicit_registry: str | None,
        cwd: str,
    ) -> None:
        self.registry_path = registry_path
        self.explicit_registry = explicit_registry
        self.cwd = cwd
        super().__init__(server_address, CockpitRequestHandler)


class CockpitRequestHandler(BaseHTTPRequestHandler):
    server: CockpitServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_headers(self, status: int, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _send_html(self, html: str, status: int = HTTPStatus.OK) -> None:
        body = html.encode("utf-8")
        self._send_headers(status, "text/html; charset=utf-8", len(body))
        self.wfile.write(body)

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self._send_headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _read_overview(self) -> dict[str, Any]:
        reg_path = self.server.registry_path
        base = {
            "version": __version__,
            "registry_path": str(reg_path),
            "cwd": self.server.cwd,
            "summary": {"total": 0, "blocking": 0},
            "leases": [],
        }
        if not reg_path.exists():
            return {**base, "status": "UNINITIALIZED"}
        try:
            with Registry.open(reg_path) as registry:
                registry.verify_audit_chain()
                leases = registry.list_leases()
        except (RegistryUnavailable, RuntimeError, ValueError, OSError) as exc:
            return {**base, "status": "BLOCKED", "error": str(exc)}
        return {
            **base,
            "status": "VERIFIED",
            "summary": {
                "total": len(leases),
                "blocking": sum(
                    1 for lease in leases if lease["state"] not in TERMINAL_STATES
                ),
            },
            "leases": leases,
        }

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path

        if route == "/":
            self._send_html(COCKPIT_HTML)
            return

        if route == "/api/overview":
            self._send_json(self._read_overview())
            return

        if route == "/api/doctor":
            report = collect_doctor_report(registry_path=str(self.server.registry_path))
            self._send_json(report)
            return

        if route == "/api/mcp-config":
            self._send_json(mcp_client_config(registry_path=self.server.explicit_registry))
            return

        if route.startswith("/api/leases/"):
            raw_id = route[len("/api/leases/") :]
            if "/" in raw_id or not raw_id:
                self._send_json({"error": "invalid lease_id"}, status=HTTPStatus.BAD_REQUEST)
                return
            lease_id = urllib.parse.unquote(raw_id)
            if not lease_id.strip():
                self._send_json({"error": "invalid lease_id"}, status=HTTPStatus.BAD_REQUEST)
                return
            reg_path = self.server.registry_path
            if not reg_path.exists():
                self._send_json(
                    {"error": f"registry does not exist at {reg_path}"},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return
            try:
                with Registry.open(reg_path) as registry:
                    registry.verify_audit_chain()
                    lease = registry.get_lease(lease_id)
                    payload = {
                        "lease": lease,
                        "observations": registry.list_observations(lease_id),
                        "audit": registry.list_audit_events(lease_id),
                    }
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                return
            except (RegistryUnavailable, RuntimeError, ValueError, OSError) as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.SERVICE_UNAVAILABLE)
                return
            self._send_json(payload)
            return

        self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/api/preflight":
            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
            return

        origin = self.headers.get("Origin")
        if origin is not None and origin not in _allowed_origins(self.server.server_port):
            self._send_json({"error": "cross-origin request blocked"}, status=HTTPStatus.FORBIDDEN)
            return

        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._send_json(
                {"error": "Content-Type must be application/json"},
                status=HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
            )
            return

        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json({"error": "invalid Content-Length"}, status=HTTPStatus.BAD_REQUEST)
            return
        if length <= 0 or length > MAX_POST_BYTES:
            self._send_json(
                {"error": f"request body size must be between 1 and {MAX_POST_BYTES} bytes"},
                status=HTTPStatus.BAD_REQUEST,
            )
            return

        raw_body = self.rfile.read(length)
        try:
            body = loads_strict(raw_body)
        except (json.JSONDecodeError, ValueError, TypeError, UnicodeError) as exc:
            self._send_json({"error": f"invalid JSON payload: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        if not isinstance(body, dict):
            self._send_json({"error": "JSON body must be an object"}, status=HTTPStatus.BAD_REQUEST)
            return

        extra = sorted(set(body) - {"project_path", "worktree_path", "candidate_digest", "ports"})
        if extra:
            self._send_json(
                {"error": f"unexpected field(s): {', '.join(extra)}"},
                status=HTTPStatus.BAD_REQUEST,
            )
            return

        project_path = body.get("project_path")
        if not isinstance(project_path, str) or not project_path.strip():
            self._send_json({"error": "project_path is required"}, status=HTTPStatus.BAD_REQUEST)
            return
        project_path = project_path.strip()

        worktree_path = body.get("worktree_path")
        if worktree_path is not None:
            if not isinstance(worktree_path, str) or not worktree_path.strip():
                self._send_json(
                    {"error": "worktree_path must be a non-empty string"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            worktree_path = worktree_path.strip()

        raw_ports = body.get("ports")
        ports: list[int] = []
        if raw_ports is not None:
            if not isinstance(raw_ports, list):
                self._send_json({"error": "ports must be a list of integers"}, status=HTTPStatus.BAD_REQUEST)
                return
            for item in raw_ports:
                if isinstance(item, bool) or not isinstance(item, int) or not (1 <= item <= 65535):
                    self._send_json(
                        {"error": "every port must be an integer between 1 and 65535"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                ports.append(item)

        raw_candidate = body.get("candidate_digest")
        if raw_candidate is not None and not isinstance(raw_candidate, str):
            self._send_json({"error": "candidate_digest must be a string"}, status=HTTPStatus.BAD_REQUEST)
            return

        reg_path = self.server.registry_path
        if not reg_path.exists():
            self._send_json(
                {"error": f"registry does not exist at {reg_path}; run `obveri init` first"},
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return

        try:
            if raw_candidate is None or not raw_candidate.strip() or raw_candidate.strip().lower() == "auto":
                target = worktree_path or project_path
                root = git_worktree_root(target)
                resolved_candidate = candidate_digest(root)
                if worktree_path is None:
                    worktree_path = str(root)
            else:
                resolved_candidate = raw_candidate.strip()

            with Registry.open(reg_path) as registry:
                registry.verify_audit_chain()
                result = preflight_scope(
                    registry,
                    project_path=project_path,
                    worktree_path=worktree_path,
                    candidate_digest=resolved_candidate,
                    ports=ports,
                )
        except (RegistryUnavailable, CandidateChangedError, ValueError, RuntimeError, OSError) as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        self._send_json(result)


def create_cockpit_server(
    *,
    registry_path: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8799,
    cwd: str | None = None,
) -> CockpitServer:
    """Create a loopback-bound live Obveri Black Box Cockpit server."""
    safe_host = _assert_loopback(host)
    if not (0 <= port <= 65535):
        raise ValueError("port must be between 0 and 65535")
    resolved_registry, _ = resolve_registry_path(
        registry_path,
        require_existing_when_default=False,
        allow_os_default=True,
    )
    return CockpitServer(
        (safe_host, port),
        registry_path=resolved_registry,
        explicit_registry=registry_path,
        cwd=cwd or os.getcwd(),
    )


def serve_cockpit(
    *,
    registry_path: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8799,
    open_browser: bool = True,
) -> int:
    server = create_cockpit_server(registry_path=registry_path, host=host, port=port)
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}/"
    print(f"Obveri Black Box Cockpit running at {url}")
    print(f"  Registry: {server.registry_path}")
    print("  Mode:     observe & preflight only (loopback, no kill capability)")
    print("  Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0
