from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.broker_cli import main as broker_main
from obveri.broker_service import BrokerClient, BrokerService, _load_authkey
from obveri.broker_state import BrokerStateUnavailable
from obveri.observer import LocalProcessObserver
from obveri.registry import Registry, RegistryUnavailable


class BrokerCredentialTests(unittest.TestCase):
    def test_duplicate_credential_keys_fail_closed_without_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory)
            credential_path = state_dir / "ipc-auth.json"
            credential_path.write_text(
                '{"format_version":1,"format_version":1,'
                '"protected_authkey":"dpapi-v1:placeholder"}\n',
                encoding="utf-8",
            )
            original = credential_path.read_bytes()
            with (
                mock.patch(
                    "obveri.broker_service.unprotect_secret",
                    return_value=b"x" * 32,
                ),
                self.assertRaises(BrokerStateUnavailable),
            ):
                _load_authkey(state_dir, create=False)
            self.assertEqual(credential_path.read_bytes(), original)


@unittest.skipUnless(sys.platform == "win32", "Windows broker service contract")
class BrokerServiceTests(unittest.TestCase):
    def test_open_uses_wal_for_stable_concurrent_sidecar_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            with BrokerService.open(
                registry_path=root / "resources.db",
                state_directory=root / "broker",
            ) as service:
                mode = service.registry.connection.execute("PRAGMA journal_mode").fetchone()
                self.assertIsNotNone(mode)
                self.assertEqual(mode[0], "wal")

    def test_open_rejects_non_wal_registry_and_cleans_partial_components(self):
        with tempfile.TemporaryDirectory() as directory:
            state = mock.Mock()
            state.directory = Path(directory) / "broker"
            registry = mock.Mock()
            registry.connection.execute.return_value.fetchone.return_value = ("delete",)

            with (
                mock.patch("obveri.broker_service.BrokerStateStore.open", return_value=state),
                mock.patch("obveri.broker_service._load_authkey", return_value=b"authkey"),
                mock.patch("obveri.broker_service.Registry.open", return_value=registry),
                self.assertRaisesRegex(RegistryUnavailable, "requires WAL journal mode"),
            ):
                BrokerService.open(
                    registry_path=Path(directory) / "resources.db",
                    state_directory=Path(directory) / "broker",
                )

            registry.close.assert_called_once_with()
            state.close.assert_called_once_with()

    def test_close_failure_remains_retryable_through_service(self):
        state = mock.Mock()
        registry = mock.Mock()
        runtime = mock.Mock()
        server = mock.Mock()
        runtime.close.side_effect = [RuntimeError("native-close-failed"), None]
        service = BrokerService(
            state=state, registry=registry, runtime=runtime, server=server
        )

        with self.assertRaisesRegex(RuntimeError, "broker service close failed"):
            service.close()
        self.assertFalse(service._closed)
        registry.close.assert_not_called()
        state.close.assert_not_called()
        service.close()
        self.assertTrue(service._closed)
        self.assertEqual(runtime.close.call_count, 2)
        registry.close.assert_called_once_with()
        state.close.assert_called_once_with()

    def test_context_exit_preserves_body_error_when_close_fails(self):
        service = object.__new__(BrokerService)
        with (
            mock.patch.object(
                service, "close", side_effect=RuntimeError("close-secondary")
            ),
            self.assertRaisesRegex(ValueError, "body-primary") as raised,
            service,
        ):
            raise ValueError("body-primary")

        self.assertTrue(
            any("close-secondary" in note for note in raised.exception.__notes__)
        )

    def test_open_failure_attempts_all_cleanup_and_preserves_primary_error(self):
        with tempfile.TemporaryDirectory() as directory:
            state = mock.Mock()
            state.directory = Path(directory) / "broker"
            registry = mock.Mock()
            registry.connection.execute.return_value.fetchone.return_value = ("wal",)
            runtime = mock.Mock()
            runtime.close.side_effect = RuntimeError("runtime-close-failed")

            with (
                mock.patch(
                    "obveri.broker_service.BrokerStateStore.open",
                    return_value=state,
                ),
                mock.patch(
                    "obveri.broker_service._load_authkey", return_value=b"authkey"
                ),
                mock.patch(
                    "obveri.broker_service.Registry.open", return_value=registry
                ),
                mock.patch(
                    "obveri.broker_service.WindowsJobRuntime", return_value=runtime
                ),
                mock.patch(
                    "obveri.broker_service.AuthenticatedLocalServer",
                    side_effect=ValueError("server-construction-failed"),
                ),
                self.assertRaisesRegex(ValueError, "server-construction-failed"),
            ):
                BrokerService.open(
                    registry_path=Path(directory) / "resources.db",
                    state_directory=Path(directory) / "broker",
                )

            runtime.close.assert_called_once_with()
            registry.close.assert_called_once_with()
            state.close.assert_called_once_with()

    def test_authenticated_pipe_golden_path_start_status_closeout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry_path = root / "resources.db"
            state_dir = root / "broker"
            ready = threading.Event()
            failures = []

            def run_service():
                try:
                    with BrokerService.open(
                        registry_path=registry_path, state_directory=state_dir
                    ) as service:
                        ready.set()
                        service.serve(attempts=4)
                except BaseException as exc:  # noqa: BLE001 - surface broker-thread failures
                    failures.append(exc)
                    ready.set()

            thread = threading.Thread(target=run_service)
            thread.start()
            self.assertTrue(ready.wait(timeout=5))
            self.assertEqual(failures, [])
            client = BrokerClient.open(state_dir)
            candidate = hashlib.sha256(b"dogfood-candidate").hexdigest()
            start_payload = {
                "lease_id": "lease-dogfood-001",
                "project_path": str(root),
                "worktree_path": str(root),
                "owner_actor_id": "agent:dogfood",
                "owner_session_id": "session:dogfood",
                "candidate_digest": candidate,
                "argv": [
                    sys.executable,
                    "-c",
                    "import time;time.sleep(60)",
                ],
                "cwd": str(root),
                "declared_ports": [],
                "risk_class": "low",
            }
            start = client.call(
                request_id="dogfood-start",
                action="start",
                payload=start_payload,
            )
            start_replay = client.call(
                request_id="dogfood-start",
                action="start",
                payload=start_payload,
            )
            output = io.StringIO()
            with redirect_stdout(output):
                status_exit = broker_main(
                    [
                        "call",
                        "--state-dir",
                        str(state_dir),
                        "--request-id",
                        "dogfood-status",
                        "--action",
                        "status",
                        "--payload-json",
                        json.dumps({"lease_id": "lease-dogfood-001"}),
                    ]
                )
            status = json.loads(output.getvalue())
            self.assertEqual(status_exit, 0)
            closeout = client.call(
                request_id="dogfood-closeout",
                action="closeout",
                payload={
                    "lease_id": "lease-dogfood-001",
                    "candidate_digest": candidate,
                },
            )
            thread.join(timeout=10)

            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, [])
            self.assertTrue(start["ok"], start)
            self.assertEqual(start_replay, start)
            readiness = start["result"]["readiness"]
            self.assertEqual(readiness["lease_id"], "lease-dogfood-001")
            self.assertEqual(readiness["candidate_digest"], candidate)
            self.assertEqual(readiness["policy_version"], "broker-start-readiness-v1")
            self.assertNotIn("checks", readiness)
            self.assertEqual(status["result"]["classification"], "MATCH")
            self.assertTrue(closeout["ok"], closeout)
            self.assertEqual(closeout["result"]["state"], "CLOSED")
            self.assertTrue(Path(closeout["result"]["receipt_path"]).is_file())
            self.assertIsNone(LocalProcessObserver().observe(start["result"]["pid"]))

            with Registry.open(registry_path) as registry:
                self.assertEqual(
                    registry.get_lease("lease-dogfood-001")["state"], "CLOSED"
                )
                self.assertTrue(registry.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
