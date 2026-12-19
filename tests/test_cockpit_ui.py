from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.cockpit_server import create_cockpit_server
from obveri.registry import Registry


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sample_lease(**changes):
    value = {
        "schema_version": 1,
        "lease_id": "lease-ui-001",
        "state": "REQUESTED",
        "project_path": "C:/work/ui-demo",
        "worktree_path": "C:/work/ui-demo",
        "owner_actor_id": "agent:ui-test",
        "owner_session_id": "session-ui-1",
        "candidate_digest": _digest("candidate-a"),
        "resource_type": "preview_server",
        "adapter": "local-observer-v1",
        "assurance_level": "revision_bound",
        "command_digest": _digest("command"),
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [8791],
        "resource_identity": {
            "host_id": "host-001",
            "boot_id": "boot-001",
            "pid": 4242,
            "process_start_time": "2026-11-09T00:00:00Z",
            "executable_path": "C:/Python/python.exe",
            "containment_id": "observe-only:4242",
            "observed_ports": [8791],
        },
        "fence_generation": 1,
        "created_at": "2026-11-09T00:00:00Z",
        "updated_at": "2026-11-09T00:00:00Z",
        "expires_at": None,
    }
    value.update(changes)
    return value


def _init_git_repo(directory: Path) -> Path:
    repo = directory / "ui-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Obveri Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "obveri-test@example.invalid"], cwd=repo, check=True)
    (repo / "index.py").write_text("print('black box')\n", encoding="utf-8")
    subprocess.run(["git", "add", "index.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "init"], cwd=repo, check=True)
    return repo


class LiveBlackBoxCockpitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "resources.db"
        self.token = bytes(range(32))
        with Registry.open(self.db) as registry:
            registry.register_lease(_sample_lease(), ownership_token=self.token)
            for state in ("PREPARING", "STARTING", "ACTIVE"):
                registry.transition(
                    "lease-ui-001",
                    state,
                    reason="ui test setup",
                    expected_generation=1,
                    ownership_token=self.token,
                )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _start_server(self, registry_path: Path):
        server = create_cockpit_server(
            registry_path=str(registry_path),
            host="127.0.0.1",
            port=0,
            cwd=str(self.root),
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, server.server_address[1]

    def test_non_loopback_host_is_refused(self) -> None:
        for host in ("0.0.0.0", "192.168.1.10", "example.com"):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "non-loopback"):
                create_cockpit_server(registry_path=str(self.db), host=host, port=0)

    def test_html_security_headers_and_strict_route_allowlist(self) -> None:
        server, thread, port = self._start_server(self.db)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("The <em>Black Box</em> for AI Agents", html)
                self.assertIn("กล่องดำ", html)
                self.assertIn("M699 268H556", html)
                self.assertIn("ev.sequence", html)
                self.assertIn("ev.occurred_at", html)
                self.assertIn("frame-ancestors 'none'", resp.headers.get("Content-Security-Policy", ""))
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.headers.get("Cache-Control"), "no-store")

            for blocked in ("/README.md", "/pyproject.toml", "/api/unknown"):
                with self.subTest(path=blocked):
                    with self.assertRaises(urllib.error.HTTPError) as raised:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{blocked}")
                    self.assertEqual(raised.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_overview_lease_inspect_doctor_and_mcp_config_endpoints(self) -> None:
        server, thread, port = self._start_server(self.db)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview") as resp:
                ov = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(ov["status"], "VERIFIED")
            self.assertEqual(ov["summary"], {"total": 1, "blocking": 1})
            self.assertEqual(ov["leases"][0]["lease_id"], "lease-ui-001")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/leases/lease-ui-001") as resp:
                raw_text = resp.read().decode("utf-8")
                detail = json.loads(raw_text)
            self.assertNotIn("ownership_token", raw_text.lower())
            self.assertEqual(detail["lease"]["lease_id"], "lease-ui-001")
            self.assertGreaterEqual(len(detail["audit"]), 4)

            with self.assertRaises(urllib.error.HTTPError) as missing:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/leases/does-not-exist")
            self.assertEqual(missing.exception.code, 404)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/doctor") as resp:
                doc = json.loads(resp.read().decode("utf-8"))
            self.assertIn("checks", doc)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/mcp-config") as resp:
                mcp = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(mcp["mcpServers"]["obveri"]["command"], "obveri")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_uninitialized_registry_is_reported_without_creating_storage(self) -> None:
        missing_db = self.root / "never-created.db"
        server, thread, port = self._start_server(missing_db)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview") as resp:
                ov = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(ov["status"], "UNINITIALIZED")
            self.assertFalse(missing_db.exists(), "obveri ui must never silently create missing registry")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_preflight_endpoint_handles_conflict_auto_allow_and_security_guards(self) -> None:
        repo = _init_git_repo(self.root)
        server, thread, port = self._start_server(self.db)
        try:
            # 1) Candidate conflict -> BLOCK
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/preflight",
                data=json.dumps(
                    {
                        "project_path": "C:/work/ui-demo",
                        "worktree_path": "C:/work/ui-demo",
                        "candidate_digest": _digest("candidate-b"),
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                blocked = json.loads(resp.read().decode("utf-8"))
            self.assertFalse(blocked["allowed"])
            self.assertIn("CANDIDATE_CONFLICT", {b["code"] for b in blocked["blockers"]})

            # 2) Auto-hashed Git worktree -> ALLOW
            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/preflight",
                data=json.dumps({"project_path": str(repo), "candidate_digest": "auto"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_ok) as resp:
                allowed = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(allowed["allowed"])
            self.assertEqual(len(allowed["scope"]["candidate_digest"]), 64)

            # 3) Cross-origin POST -> 403 Forbidden
            req_csrf = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/preflight",
                data=json.dumps({"project_path": str(repo)}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(req_csrf)
            self.assertEqual(raised.exception.code, 403)

            # 4) Duplicate JSON key -> 400 Bad Request
            req_dup = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/preflight",
                data=b'{"project_path":"a","project_path":"b"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(req_dup)
            self.assertEqual(raised.exception.code, 400)

            # 5) Wrong Content-Type -> 415 Unsupported Media Type
            req_ct = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/preflight",
                data=b'{"project_path":"a"}',
                headers={"Content-Type": "text/plain"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(req_ct)
            self.assertEqual(raised.exception.code, 415)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
