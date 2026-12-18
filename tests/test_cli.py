import contextlib
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri import __version__
from obveri.cli import main
from obveri.preflight import preflight_scope
from obveri.registry import Registry


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sample_lease(**changes):
    identity = {
        "host_id": "host-001",
        "boot_id": "boot-001",
        "pid": 4242,
        "process_start_time": "2026-11-09T00:00:00Z",
        "executable_path": "C:/Python/python.exe",
        "containment_id": "observe-only:4242",
        "observed_ports": [8799],
    }
    value = {
        "schema_version": 1,
        "lease_id": "lease-001",
        "state": "REQUESTED",
        "project_path": "C:/work/obveri",
        "worktree_path": "C:/work/obveri",
        "owner_actor_id": "agent:test",
        "owner_session_id": "session-001",
        "candidate_digest": digest("candidate-a"),
        "resource_type": "preview_server",
        "adapter": "local-observer-v1",
        "assurance_level": "revision_bound",
        "command_digest": digest("command"),
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [8799],
        "resource_identity": identity,
        "fence_generation": 1,
        "created_at": "2026-11-09T00:00:00Z",
        "updated_at": "2026-11-09T00:00:00Z",
        "expires_at": None,
    }
    value.update(changes)
    return value


class FakePortObserver:
    def __init__(self, listeners):
        self.listeners = listeners
        self.kill_calls = 0

    def listening_pids(self, ports):
        return {port: self.listeners.get(port, []) for port in ports}

    def kill(self, pid):
        self.kill_calls += 1
        raise AssertionError("preflight must never kill")


class CliAndPreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "resources.db"
        self.ownership_token = bytes(range(32))
        with Registry.open(self.db) as registry:
            registry.register_lease(
                sample_lease(), ownership_token=self.ownership_token
            )
            for state in ("PREPARING", "STARTING", "ACTIVE"):
                registry.transition(
                    "lease-001",
                    state,
                    reason="test setup",
                    expected_generation=1,
                    ownership_token=self.ownership_token,
                )

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["--registry", str(self.db), *arguments])
        return code, json.loads(stdout.getvalue()), stderr.getvalue()

    def test_run_parser_preserves_direct_command_after_separator(self):
        from obveri.cli import build_parser

        parsed = build_parser().parse_args(
            [
                "run",
                "--client-id",
                "agent:test",
                "--",
                "C:/Python/python.exe",
                "-c",
                "print('ok')",
            ]
        )

        self.assertEqual(parsed.command, "run")
        self.assertEqual(parsed.client_id, "agent:test")
        self.assertEqual(
            parsed.child_argv,
            ["C:/Python/python.exe", "-c", "print('ok')"],
        )

    def test_run_parser_requires_literal_separator(self):
        from obveri.cli import CliUsageError, build_parser

        with self.assertRaisesRegex(CliUsageError, "literal --"):
            build_parser().parse_args(["run", "C:/Python/python.exe"])

    def test_run_unsupported_executable_emits_one_precheck_and_leaves_no_residue(self):
        with tempfile.TemporaryDirectory() as local_app_data:
            stdout = io.StringIO()
            stderr = io.StringIO()
            previous = os.environ.get("LOCALAPPDATA")
            os.environ["LOCALAPPDATA"] = local_app_data
            try:
                with (
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    code = main(["run", "--", "C:/tools/example.cmd"])
            finally:
                if previous is None:
                    os.environ.pop("LOCALAPPDATA", None)
                else:
                    os.environ["LOCALAPPDATA"] = previous

            self.assertEqual(code, 2)
            self.assertEqual(stdout.getvalue(), "")
            lines = stderr.getvalue().splitlines()
            self.assertEqual(len(lines), 1)
            prefix, raw = lines[0].split("\t", 1)
            self.assertEqual(prefix, "OBVERI_PRECHECK_V1")
            payload = json.loads(raw)
            self.assertEqual(
                set(payload),
                {
                    "schema_version",
                    "diagnostic",
                    "wrapper_pid",
                    "invoked_at",
                    "stage",
                    "outcome",
                    "termination_reason",
                    "run_id",
                    "result_jsonl",
                    "error",
                },
            )
            expected = "EXECUTABLE_UNSUPPORTED" if sys.platform == "win32" else "PLATFORM_UNSUPPORTED"
            self.assertEqual(payload["error"]["code"], expected)
            self.assertEqual(list(Path(local_app_data).iterdir()), [])

    def test_version_does_not_require_registry(self):
        stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            self.assertRaises(SystemExit) as stopped,
        ):
            main(["--version"])
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(stdout.getvalue().strip(), f"obveri {__version__}")

    def test_list_and_inspect_expose_traceable_state_without_secrets(self):
        code, listed, stderr = self.run_cli("list")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(listed["summary"], {"total": 1, "blocking": 1})
        self.assertEqual(listed["leases"][0]["lease_id"], "lease-001")

        code, inspected, stderr = self.run_cli("inspect", "lease-001")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(inspected["lease"]["candidate_digest"], digest("candidate-a"))
        self.assertEqual(inspected["audit"][0]["event_type"], "lease.registered")
        self.assertNotIn("ownership_token", json.dumps(inspected).lower())

    def test_missing_terminal_evidence_does_not_permanently_block_scope_reuse(self):
        with Registry.open(self.db) as registry:
            missing = registry.record_reconciliation(
                "lease-001",
                classification="MISSING",
                observed_identity=None,
                target_state="MISSING",
                expected_generation=1,
                ownership_token=self.ownership_token,
            )
            self.assertEqual(missing["state"], "MISSING")

        code, listed, stderr = self.run_cli("list")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(listed["summary"], {"total": 1, "blocking": 0})

        with Registry.open(self.db) as registry:
            result = preflight_scope(
                registry,
                project_path="C:/work/obveri",
                worktree_path="C:/work/obveri",
                candidate_digest=digest("candidate-a"),
                ports=[8799],
                port_observer=FakePortObserver({}),
            )
        self.assertTrue(result["allowed"], result["blockers"])
        self.assertEqual(result["blockers"], [])
        self.assertEqual(
            result["policy"], "observe-only; no automatic cleanup capability"
        )

    def test_cli_preflight_blocks_candidate_conflict_with_exit_two(self):
        code, result, stderr = self.run_cli(
            "preflight",
            "--project",
            "C:/work/obveri",
            "--worktree",
            "C:/work/obveri",
            "--candidate",
            digest("candidate-b"),
        )
        self.assertEqual(code, 2, stderr)
        self.assertFalse(result["allowed"])
        self.assertIn(
            "CANDIDATE_CONFLICT", {item["code"] for item in result["blockers"]}
        )

    def test_preflight_decides_from_one_verified_snapshot_during_concurrent_change(
        self,
    ):
        with Registry.open(self.db) as registry:
            registry.connection.execute("PRAGMA journal_mode = WAL")
            original_verify = registry.verify_audit_chain
            verify_calls = 0

            def tamper_after_second_verification():
                nonlocal verify_calls
                result = original_verify()
                verify_calls += 1
                if verify_calls == 2:
                    writer = sqlite3.connect(self.db)
                    try:
                        writer.create_function(
                            "obveri_write_authorized", 0, lambda: 1
                        )
                        writer.execute(
                            "DELETE FROM leases WHERE lease_id = 'lease-001'"
                        )
                        writer.commit()
                    finally:
                        writer.close()
                return result

            registry.verify_audit_chain = tamper_after_second_verification
            result = preflight_scope(
                registry,
                project_path="C:/work/obveri",
                worktree_path="C:/work/obveri",
                candidate_digest=digest("candidate-b"),
                ports=[],
                port_observer=FakePortObserver({}),
            )

        self.assertGreaterEqual(verify_calls, 2)
        self.assertFalse(result["allowed"])
        self.assertIn(
            "CANDIDATE_CONFLICT", {item["code"] for item in result["blockers"]}
        )

    def test_cli_usage_errors_are_structured_json_with_exit_one(self):
        cases = (
            [],
            ["--registry", str(self.db)],
            ["--registry", str(self.db), "unknown-command"],
            [
                "--registry",
                str(self.db),
                "preflight",
                "--project",
                "C:/work/other",
                "--candidate",
                digest("candidate"),
                "--port",
                "not-an-integer",
            ],
        )
        for arguments in cases:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with self.subTest(arguments=arguments):
                with (
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    code = main(arguments)
                self.assertEqual(code, 1)
                self.assertEqual(stdout.getvalue(), "")
                error = json.loads(stderr.getvalue())
                self.assertFalse(error["allowed"])
                self.assertEqual(error["code"], "USAGE_ERROR")

    def test_invalid_candidate_or_ports_fail_closed_before_observation(self):
        observer = FakePortObserver({})
        with Registry.open(self.db) as registry:
            with self.assertRaisesRegex(ValueError, "candidate"):
                preflight_scope(
                    registry,
                    project_path="C:/work/clear",
                    worktree_path=None,
                    candidate_digest="not-a-digest",
                    ports=[],
                    port_observer=observer,
                )
            with self.assertRaisesRegex(ValueError, "port"):
                preflight_scope(
                    registry,
                    project_path="C:/work/clear",
                    worktree_path=None,
                    candidate_digest=digest("candidate"),
                    ports=[0],
                    port_observer=observer,
                )
        self.assertEqual(observer.kill_calls, 0)

    def test_preflight_rejects_incomplete_or_malformed_observer_results(self):
        class ResultObserver:
            def __init__(self, result):
                self.result = result

            def listening_pids(self, ports):
                return self.result

        cases = [
            {},
            {8799: []},
            {8799: [], 9000: [], 9001: []},
            {8799: [], 9000: [0]},
            {8799: [], 9000: ["123"]},
            [],
        ]
        with Registry.open(self.db) as registry:
            for result in cases:
                with self.subTest(result=result), self.assertRaises(RuntimeError):
                    preflight_scope(
                        registry,
                        project_path="C:/work/clear",
                        worktree_path=None,
                        candidate_digest=digest("candidate"),
                        ports=[8799, 9000],
                        port_observer=ResultObserver(result),
                    )

    def test_unknown_listener_is_blocked_and_never_killed(self):
        observer = FakePortObserver({9000: [7777]})
        with Registry.open(self.db) as registry:
            result = preflight_scope(
                registry,
                project_path="C:/work/other",
                worktree_path="C:/work/other",
                candidate_digest=digest("other"),
                ports=[9000],
                port_observer=observer,
            )
        self.assertFalse(result["allowed"])
        self.assertEqual(result["blockers"][0]["code"], "UNKNOWN_PORT_LISTENER")
        self.assertEqual(observer.kill_calls, 0)

    def test_unrelated_clear_scope_is_allowed(self):
        observer = FakePortObserver({})
        with Registry.open(self.db) as registry:
            result = preflight_scope(
                registry,
                project_path="C:/work/other",
                worktree_path="C:/work/other",
                candidate_digest=digest("other"),
                ports=[9000],
                port_observer=observer,
            )
        self.assertTrue(result["allowed"])
        self.assertEqual(result["blockers"], [])

    def test_init_and_default_registry_via_env_fail_closed_before_init(self):
        default_db = Path(self.tmp.name) / "env-default" / "resources.db"
        previous = os.environ.get("OBVERI_REGISTRY")
        os.environ["OBVERI_REGISTRY"] = str(default_db)
        try:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(["list"])
            self.assertEqual(code, 1)
            self.assertFalse(default_db.exists(), "list must not silently create default registry")
            self.assertIn("obveri init", stderr.getvalue())

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(["init"])
            self.assertEqual(code, 0, stderr.getvalue())
            initialized = json.loads(stdout.getvalue())
            self.assertTrue(initialized["ok"])
            self.assertTrue(initialized["created"])
            self.assertTrue(default_db.exists())

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(["list"])
            self.assertEqual(code, 0, stderr.getvalue())
            listed = json.loads(stdout.getvalue())
            self.assertEqual(listed["summary"], {"total": 0, "blocking": 0})
        finally:
            if previous is None:
                os.environ.pop("OBVERI_REGISTRY", None)
            else:
                os.environ["OBVERI_REGISTRY"] = previous

    def test_table_format_renders_human_readable_output_for_list_inspect_and_preflight(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["list", "--registry", str(self.db), "--format", "table"])
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertIn("Obveri Leases: 1 total", stdout.getvalue())
        self.assertIn("lease-001", stdout.getvalue())

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["inspect", "lease-001", "--registry", str(self.db), "--format", "table"])
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertIn("Lease: lease-001 [ACTIVE]", stdout.getvalue())
        self.assertNotIn("ownership_token", stdout.getvalue().lower())

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(
                [
                    "preflight",
                    "--registry",
                    str(self.db),
                    "--project",
                    "C:/work/obveri",
                    "--worktree",
                    "C:/work/obveri",
                    "--candidate",
                    digest("candidate-b"),
                    "--format",
                    "table",
                ]
            )
        self.assertEqual(code, 2, stderr.getvalue())
        self.assertIn("Obveri Preflight: BLOCK", stdout.getvalue())
        self.assertIn("CANDIDATE_CONFLICT", stdout.getvalue())

    def test_preflight_auto_derives_candidate_digest_from_git_worktree(self):
        import subprocess

        repo = Path(self.tmp.name) / "auto-repo"
        repo.mkdir()
        subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Obveri Test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "obveri-test@example.invalid"], cwd=repo, check=True)
        (repo / "main.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "main.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "--quiet", "-m", "init"], cwd=repo, check=True)

        code, result, stderr = self.run_cli("preflight", "--project", str(repo))
        self.assertEqual(code, 0, stderr)
        self.assertTrue(result["allowed"])
        self.assertEqual(len(result["scope"]["candidate_digest"]), 64)


if __name__ == "__main__":
    unittest.main()
