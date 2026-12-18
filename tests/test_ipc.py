from __future__ import annotations

import ctypes
import secrets
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

if sys.platform == "win32":
    import _winapi
else:  # pragma: no cover - native tests are skipped off Windows
    _winapi = None

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.broker import BrokerCore
import obveri.ipc as ipc_module
from obveri.ipc import (
    AuthenticatedLocalClient,
    AuthenticatedLocalServer,
    IpcAuthenticationFailed,
    IpcAuthorizationFailed,
    IpcMessageTooLarge,
    IpcTimeout,
    IpcUnavailable,
    MAX_MESSAGE_BYTES,
    _PIPE_REJECT_REMOTE_CLIENTS,
    _SECURITY_ATTRIBUTES,
    _SecurePipeListener,
    _auth_proof,
    _build_security_sddl,
    _client_authenticate,
    _connect_pipe,
    _receive_auth,
    _send_auth,
)




@unittest.skipUnless(sys.platform == "win32", "Windows Named Pipe contract")
class AuthenticatedIpcTests(unittest.TestCase):
    def request(self):
        return {
            "protocol_version": 1,
            "request_id": "request-0001",
            "action": "echo",
            "payload": {"value": 9},
        }

    def test_named_pipe_round_trip_dispatches_canonical_json_without_pickle(self):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return {"echo": payload["value"]}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        core = BrokerCore(actions={"echo": echo}, broker_epoch="epoch-test")
        server = AuthenticatedLocalServer(address, authkey=authkey, handler=core.handle)
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        try:
            response = AuthenticatedLocalClient(address, authkey=authkey).request(
                self.request()
            )
        finally:
            thread.join(timeout=5)
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertTrue(response["ok"])
        self.assertEqual(response["result"], {"echo": 9})
        self.assertEqual(calls, 1)

    def test_wrong_authentication_never_reaches_broker_action(self):
        calls = 0

        def echo(payload):
            nonlocal calls
            calls += 1
            return payload

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        core = BrokerCore(actions={"echo": echo}, broker_epoch="epoch-test")
        server = AuthenticatedLocalServer(address, authkey=authkey, handler=core.handle)
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        try:
            with self.assertRaises(IpcAuthenticationFailed):
                AuthenticatedLocalClient(
                    address, authkey=secrets.token_bytes(32)
                ).request(self.request())
        finally:
            thread.join(timeout=5)
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_oversized_request_is_rejected_before_connecting(self):
        client = AuthenticatedLocalClient(
            r"\\.\pipe\obveri-does-not-exist", authkey=secrets.token_bytes(32)
        )
        request = self.request()
        request["payload"] = {"value": "x" * 70_000}

        with self.assertRaises(IpcMessageTooLarge):
            client.request(request)

    def test_security_descriptor_is_protected_current_user_and_system_only(self):
        sddl, current_sid = _build_security_sddl()

        self.assertEqual(
            sddl,
            f"D:P(A;;GA;;;SY)(A;;GRGW;;;{current_sid})",
        )
        self.assertEqual(_PIPE_REJECT_REMOTE_CLIENTS, 0x00000008)

    def test_create_named_pipe_receives_remote_rejection_and_security_attributes(self):
        observed = {}

        def capture_create(*arguments):
            attributes = ctypes.cast(
                arguments[7], ctypes.POINTER(_SECURITY_ATTRIBUTES)
            ).contents
            observed.update(
                open_mode=arguments[1],
                pipe_mode=arguments[2],
                attribute_length=attributes.nLength,
                descriptor=attributes.lpSecurityDescriptor,
                inheritable=attributes.bInheritHandle,
            )
            return 12345

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        with mock.patch.object(_winapi, "CreateNamedPipe", side_effect=capture_create):
            listener = _SecurePipeListener(address, accept_timeout=0.1)
        listener._pending_handle = None
        listener.close()

        self.assertTrue(observed["pipe_mode"] & _PIPE_REJECT_REMOTE_CLIENTS)
        self.assertTrue(observed["open_mode"] & _winapi.FILE_FLAG_OVERLAPPED)
        self.assertTrue(observed["open_mode"] & _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE)
        self.assertEqual(observed["attribute_length"], ctypes.sizeof(_SECURITY_ATTRIBUTES))
        self.assertTrue(observed["descriptor"])
        self.assertFalse(observed["inheritable"])

    def test_every_listener_handle_reasserts_first_pipe_instance_ownership(self):
        open_modes = []

        def capture_create(*arguments):
            open_modes.append(arguments[1])
            return 12345 + len(open_modes)

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        with (
            mock.patch.object(_winapi, "CreateNamedPipe", side_effect=capture_create),
            mock.patch.object(_winapi, "CloseHandle"),
        ):
            listener = _SecurePipeListener(address, accept_timeout=0.1)
            reacquired_handle = listener._new_handle()
            listener.close()
            _winapi.CloseHandle(reacquired_handle)

        self.assertEqual(len(open_modes), 2)
        self.assertTrue(
            all(mode & _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE for mode in open_modes)
        )

    def test_unauthorized_credential_role_never_reaches_broker_action(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        server = AuthenticatedLocalServer(
            address,
            authkey=authkey,
            handler=handler,
            credential_role="local-operator",
            allowed_roles={"local-operator"},
        )
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        try:
            with self.assertRaises(IpcAuthorizationFailed):
                AuthenticatedLocalClient(
                    address, authkey=authkey, credential_role="local-auditor"
                ).request(self.request())
        finally:
            thread.join(timeout=2)
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_silent_client_authentication_is_bounded_without_dispatch(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        server = AuthenticatedLocalServer(
            address,
            authkey=secrets.token_bytes(32),
            handler=handler,
            io_timeout=0.1,
            accept_timeout=0.05,
        )
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        raw_handle = None
        try:
            _winapi.WaitNamedPipe(address, 1000)
            raw_handle = _winapi.CreateFile(
                address,
                _winapi.GENERIC_READ | _winapi.GENERIC_WRITE,
                0,
                _winapi.NULL,
                _winapi.OPEN_EXISTING,
                _winapi.FILE_FLAG_OVERLAPPED,
                _winapi.NULL,
            )
            thread.join(timeout=2)
        finally:
            if raw_handle is not None:
                _winapi.CloseHandle(raw_handle)
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_partial_authentication_after_challenge_is_bounded_without_dispatch(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        server = AuthenticatedLocalServer(
            address,
            authkey=secrets.token_bytes(32),
            handler=handler,
            io_timeout=0.1,
            accept_timeout=0.05,
        )
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        connection = None
        try:
            connection = _connect_pipe(address, timeout=1.0)
            _send_auth(
                connection,
                {"role": "local-operator", "type": "hello"},
                1.0,
            )
            challenge = _receive_auth(connection, 1.0)
            self.assertEqual(challenge["type"], "challenge")
            thread.join(timeout=2)
        finally:
            if connection is not None:
                connection.close()
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_wrong_peer_sid_fails_closed_before_dispatch(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        def reject_peer(handle):
            raise IpcAuthorizationFailed("wrong-user-injected")

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        server = AuthenticatedLocalServer(
            address,
            authkey=authkey,
            handler=handler,
            _peer_authorizer=reject_peer,
        )
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        try:
            with self.assertRaises(IpcAuthenticationFailed):
                AuthenticatedLocalClient(address, authkey=authkey).request(self.request())
        finally:
            thread.join(timeout=2)
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_revert_to_self_failure_is_fatal_not_recoverable_authorization(self):
        with (
            mock.patch.object(
                ipc_module._advapi32,
                "ImpersonateNamedPipeClient",
                return_value=True,
            ),
            mock.patch.object(
                ipc_module._advapi32,
                "OpenThreadToken",
                return_value=False,
            ),
            mock.patch.object(
                ipc_module._advapi32,
                "RevertToSelf",
                return_value=False,
            ),
        ):
            with self.assertRaises(RuntimeError) as caught:
                ipc_module._authorize_client_peer(12345)

        self.assertNotIsInstance(caught.exception, IpcUnavailable)
        self.assertIn("impersonation", str(caught.exception))

    def test_connection_close_defers_handle_close_until_active_io_drains(self):
        entered_wait = threading.Event()
        release_wait = threading.Event()
        failures = []

        class FakeOverlapped:
            def cancel(self):
                return None

        overlapped = FakeOverlapped()

        def wait_for_completion(active, timeout, operation):
            self.assertIs(active, overlapped)
            entered_wait.set()
            if not release_wait.wait(timeout=1):
                raise AssertionError("test did not release active I/O")
            return 1, 0

        pipe = ipc_module._MessagePipe(12345)

        def send():
            try:
                pipe.send(b"x", timeout=1.0)
            except BaseException as exc:
                failures.append(exc)

        with (
            mock.patch.object(
                ipc_module._winapi,
                "WriteFile",
                return_value=(overlapped, ipc_module._ERROR_IO_PENDING),
            ),
            mock.patch.object(
                ipc_module,
                "_wait_overlapped",
                side_effect=wait_for_completion,
            ),
            mock.patch.object(ipc_module._winapi, "CloseHandle") as close_handle,
        ):
            thread = threading.Thread(target=send)
            thread.start()
            self.assertTrue(entered_wait.wait(timeout=1))
            pipe.close()
            closed_before_drain = close_handle.called
            release_wait.set()
            thread.join(timeout=1)

        self.assertFalse(thread.is_alive())
        self.assertFalse(closed_before_drain)
        self.assertEqual(failures, [])
        close_handle.assert_called_once_with(12345)

    def test_abnormal_overlapped_wait_cancels_and_drains_before_raising(self):
        class FakeOverlapped:
            event = 12345

            def __init__(self):
                self.cancelled = False
                self.drained = False

            def cancel(self):
                self.cancelled = True

            def GetOverlappedResult(self, wait):
                self.drained = wait
                error = OSError("operation aborted")
                error.winerror = ipc_module._ERROR_OPERATION_ABORTED
                raise error

        overlapped = FakeOverlapped()
        with mock.patch.object(
            ipc_module._winapi,
            "WaitForMultipleObjects",
            return_value=ipc_module._winapi.WAIT_OBJECT_0 + 1,
        ):
            with self.assertRaises(IpcUnavailable):
                ipc_module._wait_overlapped(overlapped, 0.1, "test")

        self.assertTrue(overlapped.cancelled)
        self.assertTrue(overlapped.drained)

    def test_overlapped_wait_oserror_cancels_and_drains_before_raising(self):
        class FakeOverlapped:
            event = 12345

            def __init__(self):
                self.cancelled = False
                self.drained = False

            def cancel(self):
                self.cancelled = True

            def GetOverlappedResult(self, wait):
                self.drained = wait
                error = OSError("operation aborted")
                error.winerror = ipc_module._ERROR_OPERATION_ABORTED
                raise error

        wait_error = OSError("wait failed")
        wait_error.winerror = 6
        overlapped = FakeOverlapped()
        with mock.patch.object(
            ipc_module._winapi,
            "WaitForMultipleObjects",
            side_effect=wait_error,
        ):
            with self.assertRaises(IpcUnavailable):
                ipc_module._wait_overlapped(overlapped, 0.1, "test")

        self.assertTrue(overlapped.cancelled)
        self.assertTrue(overlapped.drained)

    def test_missing_credential_capability_fails_before_dispatch(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        server = AuthenticatedLocalServer(
            address,
            authkey=authkey,
            handler=handler,
            credential_capabilities=(),
        )
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        try:
            with self.assertRaises(IpcAuthorizationFailed):
                AuthenticatedLocalClient(address, authkey=authkey).request(self.request())
        finally:
            thread.join(timeout=2)
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_malformed_authenticated_nonce_fails_closed_without_killing_server(self):
        calls = 0
        failures = []

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        def run_server():
            try:
                server.serve(attempts=1)
            except BaseException as exc:
                failures.append(exc)

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        server = AuthenticatedLocalServer(address, authkey=authkey, handler=handler)
        thread = threading.Thread(target=run_server)
        thread.start()
        connection = None
        try:
            connection = _connect_pipe(address, timeout=1.0)
            _send_auth(
                connection,
                {"role": "local-operator", "type": "hello"},
                1.0,
            )
            challenge = _receive_auth(connection, 1.0)
            proof = _auth_proof(
                authkey,
                b"obveri-client-v1",
                "local-operator",
                challenge["nonce"],
            )
            _send_auth(
                connection,
                {
                    "nonce": "é" * 64,
                    "proof": proof,
                    "role": "local-operator",
                    "type": "client-auth",
                },
                1.0,
            )
            thread.join(timeout=2)
        finally:
            if connection is not None:
                connection.close()
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(calls, 0)

    def test_duplicate_key_request_after_authentication_never_dispatches(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        server = AuthenticatedLocalServer(address, authkey=authkey, handler=handler)
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        connection = None
        try:
            connection = _connect_pipe(address, timeout=1.0)
            _client_authenticate(
                connection,
                authkey=authkey,
                credential_role="local-operator",
                timeout=1.0,
            )
            connection.send(b'{"action":"echo","action":"run"}', timeout=1.0)
            thread.join(timeout=2)
        finally:
            if connection is not None:
                connection.close()
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_raw_oversized_request_after_authentication_never_dispatches(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            return {"ok": True}

        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        authkey = secrets.token_bytes(32)
        server = AuthenticatedLocalServer(address, authkey=authkey, handler=handler)
        thread = threading.Thread(target=server.serve, kwargs={"attempts": 1})
        thread.start()
        connection = None
        try:
            connection = _connect_pipe(address, timeout=1.0)
            _client_authenticate(
                connection,
                authkey=authkey,
                credential_role="local-operator",
                timeout=1.0,
            )
            connection.send(b"x" * (MAX_MESSAGE_BYTES + 2), timeout=1.0)
            thread.join(timeout=2)
        finally:
            if connection is not None:
                connection.close()
            server.close()

        self.assertFalse(thread.is_alive())
        self.assertEqual(calls, 0)

    def test_connect_deadline_is_bounded_when_pipe_does_not_exist(self):
        client = AuthenticatedLocalClient(
            rf"\\.\pipe\obveri-missing-{secrets.token_hex(8)}",
            authkey=secrets.token_bytes(32),
            connect_timeout=0.05,
        )
        started = time.monotonic()

        with self.assertRaises(IpcTimeout):
            client.request(self.request())

        self.assertLess(time.monotonic() - started, 0.5)

    def test_close_cancels_pending_accept_with_bounded_shutdown(self):
        address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
        server = AuthenticatedLocalServer(
            address,
            authkey=secrets.token_bytes(32),
            handler=lambda request: {"ok": True},
            accept_timeout=5.0,
        )
        failures = []

        def run_server():
            try:
                server.serve()
            except BaseException as exc:
                failures.append(exc)

        thread = threading.Thread(target=run_server)
        thread.start()
        time.sleep(0.1)

        started = time.monotonic()
        server.close()
        thread.join(timeout=1)

        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertLess(time.monotonic() - started, 1.0)

    def test_immediate_close_during_accept_never_raises_or_hangs(self):
        failures = []
        started = time.monotonic()

        for _ in range(100):
            address = rf"\\.\pipe\obveri-test-{secrets.token_hex(8)}"
            server = AuthenticatedLocalServer(
                address,
                authkey=secrets.token_bytes(32),
                handler=lambda request: {"ok": True},
                accept_timeout=5.0,
            )
            caught = []

            def run_server():
                try:
                    server.serve()
                except BaseException as exc:
                    caught.append(exc)

            thread = threading.Thread(target=run_server)
            thread.start()
            server.close()
            thread.join(timeout=1)
            if thread.is_alive() or caught:
                failures.append((thread.is_alive(), caught))

        self.assertEqual(failures, [])
        self.assertLess(time.monotonic() - started, 10.0)


if __name__ == "__main__":
    unittest.main()
