from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri import __version__
from obveri.cli import main
from obveri.mcp_server import MAX_LINE_BYTES, MCP_PROTOCOL_VERSION, ObveriMcpServer, mcp_client_config
from obveri.registry import Registry


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sample_lease(**changes):
    value = {
        "schema_version": 1,
        "lease_id": "lease-mcp-001",
        "state": "REQUESTED",
        "project_path": "C:/work/mcp-demo",
        "worktree_path": "C:/work/mcp-demo",
        "owner_actor_id": "agent:mcp-test",
        "owner_session_id": "session-mcp-1",
        "candidate_digest": _digest("candidate-a"),
        "resource_type": "preview_server",
        "adapter": "local-observer-v1",
        "assurance_level": "revision_bound",
        "command_digest": _digest("command"),
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [8899],
        "resource_identity": {
            "host_id": "host-001",
            "boot_id": "boot-001",
            "pid": 4242,
            "process_start_time": "2026-11-09T00:00:00Z",
            "executable_path": "C:/Python/python.exe",
            "containment_id": "observe-only:4242",
            "observed_ports": [8899],
        },
        "fence_generation": 1,
        "created_at": "2026-11-09T00:00:00Z",
        "updated_at": "2026-11-09T00:00:00Z",
        "expires_at": None,
    }
    value.update(changes)
    return value


def _init_git_repo(directory: Path) -> Path:
    repo = directory / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Obveri Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "obveri-test@example.invalid"], cwd=repo, check=True)
    (repo / "app.py").write_text("print('hello obveri')\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "init"], cwd=repo, check=True)
    return repo


class ObveriMcpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "resources.db"
        self.token = bytes(range(32))
        with Registry.open(self.db) as registry:
            registry.register_lease(_sample_lease(), ownership_token=self.token)
            for state in ("PREPARING", "STARTING", "ACTIVE"):
                registry.transition(
                    "lease-mcp-001",
                    state,
                    reason="mcp test setup",
                    expected_generation=1,
                    ownership_token=self.token,
                )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _roundtrip(self, server: ObveriMcpServer, messages: list[str]) -> list[dict]:
        stdin = io.StringIO("\n".join(messages) + "\n")
        stdout = io.StringIO()
        code = server.serve_streams(stdin, stdout)
        self.assertEqual(code, 0)
        lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
        return [json.loads(line) for line in lines]

    def test_initialize_notification_ping_and_tools_list(self) -> None:
        server = ObveriMcpServer(default_registry=str(self.db))
        responses = self._roundtrip(
            server,
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            ],
        )
        # Notification produces no response -> exactly 3 responses.
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[0]["id"], 1)
        self.assertEqual(responses[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertEqual(responses[0]["result"]["serverInfo"], {"name": "obveri", "version": __version__})
        self.assertEqual(responses[1], {"jsonrpc": "2.0", "id": 2, "result": {}})
        tools = responses[2]["result"]["tools"]
        names = [tool["name"] for tool in tools]
        self.assertEqual(
            names,
            [
                "obveri_doctor",
                "obveri_candidate_digest",
                "obveri_list",
                "obveri_inspect",
                "obveri_preflight",
            ],
        )
        for tool in tools:
            self.assertFalse(tool["inputSchema"].get("additionalProperties", True))

    def test_list_and_inspect_tools_return_evidence_without_leaking_tokens(self) -> None:
        server = ObveriMcpServer(default_registry=str(self.db))
        responses = self._roundtrip(
            server,
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": "obveri_list", "arguments": {}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "obveri_inspect",
                            "arguments": {"lease_id": "lease-mcp-001"},
                        },
                    }
                ),
            ],
        )
        self.assertFalse(responses[0]["result"]["isError"])
        listed = json.loads(responses[0]["result"]["content"][0]["text"])
        self.assertEqual(listed["summary"], {"total": 1, "blocking": 1})
        self.assertEqual(listed["leases"][0]["lease_id"], "lease-mcp-001")

        self.assertFalse(responses[1]["result"]["isError"])
        inspected_text = responses[1]["result"]["content"][0]["text"]
        self.assertNotIn("ownership_token", inspected_text.lower())
        inspected = json.loads(inspected_text)
        self.assertEqual(inspected["lease"]["lease_id"], "lease-mcp-001")
        self.assertGreaterEqual(len(inspected["audit"]), 4)

    def test_list_fails_closed_when_registry_missing_unless_allow_init_true(self) -> None:
        missing_db = self.root / "does-not-exist.db"
        server = ObveriMcpServer(default_registry=str(missing_db))
        first = self._roundtrip(
            server,
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "obveri_list", "arguments": {}},
                    }
                )
            ],
        )[0]
        self.assertTrue(first["result"]["isError"])
        self.assertFalse(missing_db.exists(), "obveri_list must not silently create missing storage")

        second = self._roundtrip(
            server,
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "obveri_list", "arguments": {"allow_init": True}},
                    }
                )
            ],
        )[0]
        self.assertFalse(second["result"]["isError"])
        self.assertTrue(missing_db.exists())

    def test_doctor_candidate_digest_and_preflight_tools(self) -> None:
        repo = _init_git_repo(self.root)
        server = ObveriMcpServer(default_registry=str(self.db))
        responses = self._roundtrip(
            server,
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "obveri_doctor", "arguments": {}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "obveri_candidate_digest", "arguments": {"path": str(repo)}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "obveri_preflight",
                            "arguments": {
                                "project_path": "C:/work/mcp-demo",
                                "worktree_path": "C:/work/mcp-demo",
                                "candidate_digest": _digest("candidate-b"),
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "obveri_preflight",
                            "arguments": {"project_path": str(repo)},
                        },
                    }
                ),
            ],
        )
        doctor = json.loads(responses[0]["result"]["content"][0]["text"])
        self.assertIn("checks", doctor)
        self.assertFalse(responses[0]["result"]["isError"])

        hashed = json.loads(responses[1]["result"]["content"][0]["text"])
        self.assertEqual(len(hashed["candidate_digest"]), 64)
        self.assertEqual(Path(hashed["worktree_root"]).resolve(), repo.resolve())

        # Conflict is a valid BLOCK admission result (isError must be false)
        self.assertFalse(responses[2]["result"]["isError"])
        blocked = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertFalse(blocked["allowed"])
        self.assertIn("CANDIDATE_CONFLICT", {b["code"] for b in blocked["blockers"]})

        # Auto-hashed clear Git repo -> ALLOW
        self.assertFalse(responses[3]["result"]["isError"])
        allowed = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertTrue(allowed["allowed"])
        self.assertEqual(allowed["scope"]["candidate_digest"], hashed["candidate_digest"])

    def test_malformed_duplicate_key_oversized_and_invalid_tool_args_fail_closed(self) -> None:
        server = ObveriMcpServer(default_registry=str(self.db))
        oversized = "{" + (" " * (MAX_LINE_BYTES + 16)) + "}"
        responses = self._roundtrip(
            server,
            [
                "{not-json",
                '{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}',
                oversized,
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "obveri_list", "arguments": {"evil_flag": True}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "obveri_preflight",
                            "arguments": {"project_path": "C:/work/x", "ports": [True]},
                        },
                    }
                ),
            ],
        )
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["error"]["code"], -32700)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["error"]["code"], -32601)
        self.assertTrue(responses[4]["result"]["isError"])
        self.assertIn("unexpected argument", responses[4]["result"]["content"][0]["text"])
        self.assertTrue(responses[5]["result"]["isError"])

    def test_cli_mcp_print_config_outputs_valid_snippet(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["mcp", "--print-config", "--registry", str(self.db)])
        self.assertEqual(code, 0, stderr.getvalue())
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed, mcp_client_config(registry_path=str(self.db)))
        self.assertEqual(parsed["mcpServers"]["obveri"]["command"], "obveri")
        self.assertEqual(parsed["mcpServers"]["obveri"]["args"], ["mcp", "--registry", str(self.db)])


if __name__ == "__main__":
    unittest.main()
