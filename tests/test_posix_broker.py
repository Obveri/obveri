from __future__ import annotations

import hashlib
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.broker_service import BrokerClient, BrokerService
from obveri.broker_state import (
    BrokerStateUnavailable,
    _protect_posix_secret,
    _unprotect_posix_secret,
)
from obveri.observer import LocalProcessObserver
from obveri.registry import Registry
from obveri.ipc import IpcAuthenticationFailed, IpcAuthorizationFailed
from obveri.posix_ipc import (
    PosixLocalClient,
    PosixLocalServer,
    _FramedUnixChannel,
    _client_authenticate,
    _server_authenticate,
    authorize_unix_peer,
    unix_socket_path,
)
from obveri.posix_runtime import (
    _GATE_SCRIPT,
    PosixProcessGroupRuntime,
    parse_darwin_ps_pgid_rows,
    parse_linux_stat_pgrp,
)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class PosixBrokerUnitTests(unittest.TestCase):
    def test_gate_script_is_valid_python_syntax(self) -> None:
        compile(_GATE_SCRIPT, "<posix-gate>", "exec")

    def test_parse_linux_stat_pgrp_handles_spaces_parens_and_zombies(self) -> None:
        self.assertEqual(
            parse_linux_stat_pgrp("1234 (Web Content (1)) S 1000 1234 1234 0 -1"),
            (1234, "S", 1234),
        )
        self.assertEqual(
            parse_linux_stat_pgrp("1235 (defunct) Z 1234 1234 1234 0 -1"),
            (1235, "Z", 1234),
        )
        self.assertIsNone(parse_linux_stat_pgrp("malformed line"))

    def test_parse_darwin_ps_pgid_rows_excludes_zombies_and_other_groups(self) -> None:
        sample = "\n".join(
            [
                "  500   500 Ss",
                "  501   500 S",
                "  502   500 Z+",
                "  600   600 S",
                "not a row",
            ]
        )
        self.assertEqual(parse_darwin_ps_pgid_rows(sample, 500), [500, 501])

    def test_unix_socket_path_stays_within_sun_path_limit(self) -> None:
        short = unix_socket_path("/tmp/obv")
        self.assertEqual(short.name, "broker.sock")

        very_long = Path("/tmp") / ("a" * 40) / ("b" * 40) / ("c" * 40)
        bounded = unix_socket_path(very_long)
        self.assertLessEqual(len(os.fsencode(bounded)), 100)
        self.assertTrue(bounded.name.endswith(".sock"))

    def test_authorize_unix_peer_enforces_exact_uid_and_fails_closed(self) -> None:
        dummy_sock = object()
        self.assertEqual(
            authorize_unix_peer(dummy_sock, expected_uid=1000, peer_uid_reader=lambda _s: 1000),  # type: ignore[arg-type]
            1000,
        )
        with self.assertRaises(IpcAuthorizationFailed):
            authorize_unix_peer(dummy_sock, expected_uid=1000, peer_uid_reader=lambda _s: 1001)  # type: ignore[arg-type]
        with self.assertRaises(IpcAuthorizationFailed):
            authorize_unix_peer(
                dummy_sock,  # type: ignore[arg-type]
                expected_uid=1000,
                peer_uid_reader=lambda _s: (_ for _ in ()).throw(OSError("peercred failed")),
            )

    def test_framed_channel_mutual_hmac_handshake_rejects_wrong_key_and_role(self) -> None:
        authkey = secrets.token_bytes(32)
        wrong_key = secrets.token_bytes(32)

        def run_pair(client_key: bytes, client_role: str = "local-operator") -> tuple[Exception | None, Exception | None]:
            srv_sock, cli_sock = socket.socketpair()
            srv_chan = _FramedUnixChannel(srv_sock)
            cli_chan = _FramedUnixChannel(cli_sock)
            srv_err: list[Exception] = []

            def server_side() -> None:
                try:
                    _server_authenticate(
                        srv_chan,
                        authkey=authkey,
                        peer_authorizer=lambda _s: 1000,
                        credential_role="local-operator",
                        allowed_roles=frozenset({"local-operator"}),
                        credential_capabilities=frozenset({"broker.request"}),
                        required_capability="broker.request",
                        timeout=3.0,
                    )
                except Exception as exc:  # noqa: BLE001
                    srv_err.append(exc)
                finally:
                    srv_chan.close()

            t = threading.Thread(target=server_side, daemon=True)
            t.start()
            cli_err: Exception | None = None
            try:
                _client_authenticate(cli_chan, authkey=client_key, credential_role=client_role, timeout=3.0)
            except Exception as exc:  # noqa: BLE001
                cli_err = exc
            finally:
                cli_chan.close()
                t.join(timeout=3.0)
            return (srv_err[0] if srv_err else None, cli_err)

        self.assertEqual(run_pair(authkey), (None, None))
        s_err, c_err = run_pair(wrong_key)
        self.assertIsInstance(s_err, IpcAuthenticationFailed)
        self.assertIsInstance(c_err, IpcAuthenticationFailed)

        s_err, c_err = run_pair(authkey, client_role="unprivileged-role")
        self.assertIsInstance(s_err, IpcAuthorizationFailed)
        self.assertIsInstance(c_err, IpcAuthorizationFailed)


@unittest.skipIf(sys.platform == "win32", "Native POSIX broker tests run on Linux and macOS")
class PosixBrokerNativeTests(unittest.TestCase):
    def test_posix_secret_protection_is_purpose_bound_and_tamper_evident(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "keys" / ".local-key"
            prev = os.environ.get("OBVERI_POSIX_KEY_PATH")
            os.environ["OBVERI_POSIX_KEY_PATH"] = str(key_path)
            try:
                secret = secrets.token_bytes(32)
                envelope = _protect_posix_secret(secret, purpose="lease:demo-1")
                self.assertTrue(envelope.startswith("posix-local-v1:"))
                self.assertNotIn(secret.hex(), envelope)
                self.assertEqual(_unprotect_posix_secret(envelope, purpose="lease:demo-1"), secret)
                with self.assertRaises(BrokerStateUnavailable):
                    _unprotect_posix_secret(envelope, purpose="lease:other")
                # Tamper last char
                tampered = envelope[:-1] + ("A" if envelope[-1] != "A" else "B")
                with self.assertRaises(BrokerStateUnavailable):
                    _unprotect_posix_secret(tampered, purpose="lease:demo-1")
            finally:
                if prev is None:
                    os.environ.pop("OBVERI_POSIX_KEY_PATH", None)
                else:
                    os.environ["OBVERI_POSIX_KEY_PATH"] = prev

    def test_unix_socket_ipc_roundtrip_with_kernel_peer_uid_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "broker" / "broker.sock"
            authkey = secrets.token_bytes(32)
            with PosixLocalServer(
                sock_path,
                authkey=authkey,
                handler=lambda req: {"ok": True, "echo": req["value"]},
            ) as server:
                stop = threading.Event()
                thread = threading.Thread(target=server.serve, kwargs={"attempts": 1, "stop_event": stop}, daemon=True)
                thread.start()
                try:
                    client = PosixLocalClient(sock_path, authkey=authkey)
                    reply = client.request({"value": "hello-posix"})
                    self.assertEqual(reply, {"ok": True, "echo": "hello-posix"})
                finally:
                    stop.set()
                    thread.join(timeout=3.0)

    def test_posix_runtime_prepare_resume_descendant_containment_and_verified_terminate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "started.txt"
            child_script = (
                "import pathlib, subprocess, sys, time; "
                f"pathlib.Path({str(marker)!r}).write_text('yes'); "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                "time.sleep(60)"
            )
            runtime = PosixProcessGroupRuntime()
            try:
                identity = runtime.prepare(
                    [sys.executable, "-c", child_script],
                    cwd=tmp,
                )
                cid = identity["containment_id"]
                self.assertTrue(cid.startswith("posix-pgid:"))
                # Before resume(), workload must NOT have executed yet.
                time.sleep(0.15)
                self.assertFalse(marker.exists(), "workload must remain suspended until resume()")

                runtime.resume(cid)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and (
                    not marker.exists() or runtime.active_process_count(cid) < 2
                ):
                    time.sleep(0.05)
                self.assertTrue(marker.exists())
                self.assertGreaterEqual(runtime.active_process_count(cid), 2)
                self.assertTrue(runtime.observe(cid)["alive"])

                result = runtime.terminate(cid, timeout=5.0)
                self.assertEqual(result["active_processes"], 0)
                self.assertTrue(result["terminated"])
                self.assertEqual(runtime.active_process_count(cid), 0)
                runtime.release(cid)
            finally:
                runtime.close()

    def test_posix_broker_service_full_start_status_closeout_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(strict=True)
            key_path = root / "keys" / ".local-key"
            state_dir = root / "broker"
            reg_path = root / "resources.db"
            work_dir = root / "app"
            work_dir.mkdir()
            candidate = _digest("posix-broker-e2e")
            prev = os.environ.get("OBVERI_POSIX_KEY_PATH")
            os.environ["OBVERI_POSIX_KEY_PATH"] = str(key_path)
            ready = threading.Event()
            failures: list[BaseException] = []

            def run_service() -> None:
                try:
                    with BrokerService.open(
                        registry_path=reg_path,
                        state_directory=state_dir,
                    ) as service:
                        ready.set()
                        service.serve(attempts=3)
                except BaseException as exc:  # noqa: BLE001
                    failures.append(exc)
                    ready.set()

            try:
                thread = threading.Thread(target=run_service, daemon=True)
                thread.start()
                self.assertTrue(ready.wait(timeout=10.0))
                self.assertEqual(failures, [])

                client = BrokerClient.open(state_dir)
                started = client.call(
                    request_id="req-posix-start-001",
                    action="start",
                    payload={
                        "lease_id": "lease-posix-e2e",
                        "project_path": str(work_dir),
                        "worktree_path": str(work_dir),
                        "owner_actor_id": "agent:posix-test",
                        "owner_session_id": "session:posix-001",
                        "candidate_digest": candidate,
                        "argv": [sys.executable, "-c", "import time; time.sleep(60)"],
                        "cwd": str(work_dir),
                        "declared_ports": [],
                        "risk_class": "low",
                    },
                )
                status = client.call(
                    request_id="req-posix-status-001",
                    action="status",
                    payload={"lease_id": "lease-posix-e2e"},
                )
                closed = client.call(
                    request_id="req-posix-close-001",
                    action="closeout",
                    payload={
                        "lease_id": "lease-posix-e2e",
                        "candidate_digest": candidate,
                    },
                )
                thread.join(timeout=10.0)
                self.assertFalse(thread.is_alive())
                self.assertEqual(failures, [])

                self.assertTrue(started["ok"], started)
                self.assertEqual(started["result"]["state"], "ACTIVE")
                self.assertTrue(status["ok"], status)
                self.assertEqual(status["result"]["classification"], "MATCH")
                self.assertTrue(closed["ok"], closed)
                self.assertEqual(closed["result"]["state"], "CLOSED")
                self.assertTrue(Path(closed["result"]["receipt_path"]).is_file())
                self.assertIsNone(LocalProcessObserver().observe(started["result"]["pid"]))

                with Registry.open(reg_path) as registry:
                    self.assertEqual(registry.get_lease("lease-posix-e2e")["state"], "CLOSED")
                    self.assertTrue(registry.verify_audit_chain())
            finally:
                if prev is None:
                    os.environ.pop("OBVERI_POSIX_KEY_PATH", None)
                else:
                    os.environ["OBVERI_POSIX_KEY_PATH"] = prev


if __name__ == "__main__":
    unittest.main()
