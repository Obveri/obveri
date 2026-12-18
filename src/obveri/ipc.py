"""Hardened local IPC using secured Windows named pipes and canonical JSON."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import math
import os
import secrets
import sys
import threading
import time
from collections.abc import Callable, Collection
from ctypes import wintypes
from typing import Any, Self

from .strict_json import loads_strict

if sys.platform == "win32":
    import _winapi
else:  # pragma: no cover - Windows transport is rejected before use
    _winapi = None

MAX_MESSAGE_BYTES = 65_536
_DEFAULT_CONNECT_TIMEOUT = 5.0
_DEFAULT_ACCEPT_TIMEOUT = 0.2
_DEFAULT_IO_TIMEOUT = 5.0
_DEFAULT_ROLE = "local-operator"
_DEFAULT_CAPABILITY = "broker.request"
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
_PIPE_UNLIMITED_INSTANCES = 255
_SDDL_REVISION_1 = 1
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYSTEM_SID = "S-1-5-18"
_ERROR_BROKEN_PIPE = 109
_ERROR_FILE_NOT_FOUND = 2
_ERROR_NO_DATA = 232
_ERROR_PIPE_BUSY = 231
_ERROR_PIPE_CONNECTED = 535
_ERROR_SEM_TIMEOUT = 121
_ERROR_IO_PENDING = 997
_ERROR_MORE_DATA = 234
_ERROR_OPERATION_ABORTED = 995
_AUTH_MESSAGE_LIMIT = 4096


class IpcUnavailable(RuntimeError):
    """The local IPC transport is unavailable or malformed."""


class IpcAuthenticationFailed(IpcUnavailable):
    """The peer could not prove possession of the broker authentication key."""


class IpcAuthorizationFailed(IpcAuthenticationFailed):
    """The authenticated peer does not hold the required IPC role/capability."""


class IpcIntegrityFailure(RuntimeError):
    """Broker security state is unsafe and the serving thread must terminate."""


class IpcTimeout(IpcUnavailable):
    """A bounded IPC operation exceeded its configured deadline."""


class IpcMessageTooLarge(IpcUnavailable):
    """The framed JSON message exceeds the fixed transport limit."""


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", wintypes.LPVOID), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER_STRUCT(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.GetCurrentThread.argtypes = []
    _kernel32.GetCurrentThread.restype = wintypes.HANDLE
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL
    _kernel32.GetNamedPipeServerProcessId.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.ULONG),
    ]
    _kernel32.GetNamedPipeServerProcessId.restype = wintypes.BOOL

    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.OpenThreadToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.BOOL,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenThreadToken.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
    _advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
    _advapi32.RevertToSelf.argtypes = []
    _advapi32.RevertToSelf.restype = wintypes.BOOL
else:  # pragma: no cover - declarations exist for importability only
    _kernel32 = None
    _advapi32 = None


def _encode(value: Any) -> bytes:
    try:
        payload = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IpcUnavailable("message is not canonical JSON") from exc
    if len(payload) > MAX_MESSAGE_BYTES:
        raise IpcMessageTooLarge("message exceeds 65536 bytes")
    return payload


def _decode(payload: bytes) -> Any:
    if len(payload) > MAX_MESSAGE_BYTES:
        raise IpcMessageTooLarge("message exceeds 65536 bytes")
    try:
        return loads_strict(payload)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise IpcUnavailable("message is not strict JSON") from exc


def _validate_address(address: str) -> None:
    if sys.platform != "win32":
        raise IpcUnavailable("Golden Path Alpha IPC currently requires Windows")
    if not isinstance(address, str) or not address.startswith(r"\\.\pipe\obveri-"):
        raise ValueError("address must use the local Obveri Windows named-pipe namespace")


def _validate_authkey(authkey: bytes) -> None:
    if not isinstance(authkey, bytes) or len(authkey) < 32:
        raise ValueError("authkey must contain at least 256 bits")


def _validate_timeout(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return result


def _sid_from_token(token: int) -> str:
    needed = wintypes.DWORD()
    _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(needed.value)
    if not _advapi32.GetTokenInformation(
        token, _TOKEN_USER, buffer, needed, ctypes.byref(needed)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    token_user = ctypes.cast(buffer, ctypes.POINTER(_TOKEN_USER_STRUCT)).contents
    text = wintypes.LPWSTR()
    if not _advapi32.ConvertSidToStringSidW(token_user.User.Sid, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return str(text.value)
    finally:
        _kernel32.LocalFree(text)


def _current_user_sid() -> str:
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(
        _kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        raise IpcUnavailable("cannot open current process token") from ctypes.WinError(
            ctypes.get_last_error()
        )
    try:
        return _sid_from_token(token)
    except OSError as exc:
        raise IpcUnavailable("cannot read current process SID") from exc
    finally:
        _kernel32.CloseHandle(token)


def _build_security_sddl() -> tuple[str, str]:
    if sys.platform != "win32":
        raise IpcUnavailable("Windows security descriptors require Windows")
    current_sid = _current_user_sid()
    return f"D:P(A;;GA;;;SY)(A;;GRGW;;;{current_sid})", current_sid


def _authorized_peer_sids() -> frozenset[str]:
    return frozenset({_current_user_sid(), _SYSTEM_SID})


def _authorize_client_peer(handle: int) -> str:
    if not _advapi32.ImpersonateNamedPipeClient(handle):
        raise IpcAuthorizationFailed("cannot impersonate named-pipe client")
    token = wintypes.HANDLE()
    try:
        if not _advapi32.OpenThreadToken(
            _kernel32.GetCurrentThread(), _TOKEN_QUERY, True, ctypes.byref(token)
        ):
            raise IpcAuthorizationFailed("cannot open named-pipe client token")
        try:
            sid = _sid_from_token(token)
        except OSError as exc:
            raise IpcAuthorizationFailed("cannot read named-pipe client SID") from exc
    finally:
        if token:
            _kernel32.CloseHandle(token)
        if not _advapi32.RevertToSelf():
            raise IpcIntegrityFailure(
                "cannot end named-pipe client impersonation; broker must stop"
            )
    if sid not in _authorized_peer_sids():
        raise IpcAuthorizationFailed("named-pipe client SID is not authorized")
    return sid


def _sid_for_process(process_id: int) -> str:
    process = _kernel32.OpenProcess(
        _PROCESS_QUERY_LIMITED_INFORMATION, False, process_id
    )
    if not process:
        raise IpcAuthorizationFailed("cannot open named-pipe server process")
    token = wintypes.HANDLE()
    try:
        if not _advapi32.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
            raise IpcAuthorizationFailed("cannot open named-pipe server token")
        try:
            return _sid_from_token(token)
        except OSError as exc:
            raise IpcAuthorizationFailed("cannot read named-pipe server SID") from exc
    finally:
        if token:
            _kernel32.CloseHandle(token)
        _kernel32.CloseHandle(process)


def _authorize_server_peer(handle: int) -> str:
    process_id = wintypes.ULONG()
    if not _kernel32.GetNamedPipeServerProcessId(handle, ctypes.byref(process_id)):
        raise IpcAuthorizationFailed("cannot identify named-pipe server process")
    sid = _sid_for_process(process_id.value)
    if sid not in _authorized_peer_sids():
        raise IpcAuthorizationFailed("named-pipe server SID is not authorized")
    return sid


def _cancel_and_drain(overlapped, operation: str) -> None:
    try:
        overlapped.cancel()
    except OSError:
        pass
    try:
        overlapped.GetOverlappedResult(True)
    except OSError as exc:
        if getattr(exc, "winerror", None) != _ERROR_OPERATION_ABORTED:
            raise IpcUnavailable(f"{operation} cancellation failed") from exc


def _wait_overlapped(overlapped, timeout: float, operation: str) -> tuple[int, int]:
    milliseconds = max(1, min(math.ceil(timeout * 1000), 0xFFFFFFFE))
    try:
        result = _winapi.WaitForMultipleObjects(
            [overlapped.event], False, milliseconds
        )
    except OSError as exc:
        _cancel_and_drain(overlapped, operation)
        raise IpcUnavailable(f"named-pipe {operation} wait failed") from exc
    if result == _winapi.WAIT_TIMEOUT:
        _cancel_and_drain(overlapped, operation)
        raise IpcTimeout(f"named-pipe {operation} timed out")
    if result != _winapi.WAIT_OBJECT_0:
        _cancel_and_drain(overlapped, operation)
        raise IpcUnavailable(f"named-pipe {operation} wait failed")
    try:
        return overlapped.GetOverlappedResult(True)
    except OSError as exc:
        if getattr(exc, "winerror", None) == _ERROR_OPERATION_ABORTED:
            raise IpcUnavailable(f"named-pipe {operation} was cancelled") from exc
        raise IpcUnavailable(f"named-pipe {operation} failed") from exc


class _MessagePipe:
    def __init__(self, handle: int) -> None:
        self._handle = handle
        self._closed = False
        self._active_overlapped = None
        self._lock = threading.Lock()

    @property
    def handle(self) -> int:
        return self._handle

    def _deactivate(self, overlapped) -> None:
        handle = _winapi.INVALID_HANDLE_VALUE
        with self._lock:
            if self._active_overlapped is overlapped:
                self._active_overlapped = None
            if self._closed and self._handle != _winapi.INVALID_HANDLE_VALUE:
                handle = self._handle
                self._handle = _winapi.INVALID_HANDLE_VALUE
        if handle != _winapi.INVALID_HANDLE_VALUE:
            try:
                _winapi.CloseHandle(handle)
            except OSError:
                pass

    def send(self, payload: bytes, *, timeout: float) -> None:
        if not isinstance(payload, bytes):
            raise TypeError("named-pipe payload must be bytes")
        with self._lock:
            if self._closed:
                raise IpcUnavailable("named-pipe connection is closed")
            try:
                overlapped, error = _winapi.WriteFile(
                    self._handle, payload, overlapped=True
                )
            except OSError as exc:
                raise IpcUnavailable("named-pipe write failed") from exc
            self._active_overlapped = overlapped
        try:
            if error not in (0, _ERROR_IO_PENDING):
                raise IpcUnavailable("named-pipe write failed")
            written, result_error = _wait_overlapped(overlapped, timeout, "write")
            if result_error or written != len(payload):
                raise IpcUnavailable("named-pipe write was incomplete")
        finally:
            self._deactivate(overlapped)

    def receive(self, *, max_bytes: int, timeout: float) -> bytes:
        with self._lock:
            if self._closed:
                raise IpcUnavailable("named-pipe connection is closed")
            try:
                overlapped, error = _winapi.ReadFile(
                    self._handle, max_bytes + 1, overlapped=True
                )
            except OSError as exc:
                if getattr(exc, "winerror", None) in (
                    _ERROR_BROKEN_PIPE,
                    _ERROR_NO_DATA,
                ):
                    raise EOFError from exc
                raise IpcUnavailable("named-pipe read failed") from exc
            self._active_overlapped = overlapped
        try:
            if error not in (0, _ERROR_IO_PENDING, _ERROR_MORE_DATA):
                raise IpcUnavailable("named-pipe read failed")
            read, result_error = _wait_overlapped(overlapped, timeout, "read")
            if result_error == _ERROR_MORE_DATA or read > max_bytes:
                raise IpcMessageTooLarge("named-pipe message exceeds transport limit")
            if result_error:
                raise IpcUnavailable("named-pipe read failed")
            return bytes(overlapped.getbuffer())[:read]
        finally:
            self._deactivate(overlapped)

    def close(self) -> None:
        handle = _winapi.INVALID_HANDLE_VALUE
        with self._lock:
            if self._closed:
                return
            self._closed = True
            overlapped = self._active_overlapped
            if overlapped is None:
                handle = self._handle
                self._handle = _winapi.INVALID_HANDLE_VALUE
        if overlapped is not None:
            try:
                overlapped.cancel()
            except OSError:
                pass
        if handle != _winapi.INVALID_HANDLE_VALUE:
            try:
                _winapi.CloseHandle(handle)
            except OSError:
                pass


class _SecurePipeListener:
    def __init__(self, address: str, *, accept_timeout: float) -> None:
        self.address = address
        self.accept_timeout = accept_timeout
        self._closed = False
        self._active_handle: int | None = None
        self._pending_handle: int | None = None
        self._active_overlapped = None
        self._lock = threading.Lock()
        self.security_sddl, self.current_sid = _build_security_sddl()
        self._pending_handle = self._new_handle()

    def _new_handle(self) -> int:
        descriptor = wintypes.LPVOID()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            self.security_sddl,
            _SDDL_REVISION_1,
            ctypes.byref(descriptor),
            None,
        ):
            raise IpcUnavailable("cannot build named-pipe security descriptor")
        attributes = _SECURITY_ATTRIBUTES(
            ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, False
        )
        flags = (
            _winapi.PIPE_ACCESS_DUPLEX
            | _winapi.FILE_FLAG_OVERLAPPED
            | _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE
        )
        mode = (
            _winapi.PIPE_TYPE_MESSAGE
            | _winapi.PIPE_READMODE_MESSAGE
            | _winapi.PIPE_WAIT
            | _PIPE_REJECT_REMOTE_CLIENTS
        )
        try:
            handle = _winapi.CreateNamedPipe(
                self.address,
                flags,
                mode,
                _PIPE_UNLIMITED_INSTANCES,
                MAX_MESSAGE_BYTES + 1,
                MAX_MESSAGE_BYTES + 1,
                max(1, math.ceil(self.accept_timeout * 1000)),
                ctypes.addressof(attributes),
            )
        except OSError as exc:
            raise IpcUnavailable("cannot create secured named-pipe listener") from exc
        finally:
            _kernel32.LocalFree(descriptor)
        return handle

    def accept(self) -> _MessagePipe | None:
        with self._lock:
            if self._closed:
                return None
            handle = self._pending_handle
            self._pending_handle = None
        if handle is None:
            handle = self._new_handle()
        with self._lock:
            if self._closed:
                _winapi.CloseHandle(handle)
                return None
            self._active_handle = handle
        overlapped = None
        owns_handle = True
        try:
            try:
                overlapped = _winapi.ConnectNamedPipe(handle, overlapped=True)
            except OSError as exc:
                if getattr(exc, "winerror", None) != _ERROR_PIPE_CONNECTED:
                    raise
            if overlapped is not None:
                with self._lock:
                    self._active_overlapped = overlapped
                    closed = self._closed
                if closed:
                    overlapped.cancel()
                try:
                    _, result_error = _wait_overlapped(
                        overlapped, self.accept_timeout, "accept"
                    )
                except IpcTimeout:
                    return None
                if result_error:
                    raise IpcUnavailable("named-pipe accept failed")
            with self._lock:
                if self._closed:
                    return None
                if self._active_handle != handle:
                    raise IpcUnavailable("named-pipe accept ownership was lost")
                self._active_handle = None
                if self._active_overlapped is overlapped:
                    self._active_overlapped = None
                owns_handle = False
            return _MessagePipe(handle)
        except IpcUnavailable:
            with self._lock:
                if self._closed:
                    return None
            raise
        except OSError as exc:
            with self._lock:
                closed = self._closed
            if closed or getattr(exc, "winerror", None) in (
                _ERROR_OPERATION_ABORTED,
                _ERROR_NO_DATA,
            ):
                return None
            raise IpcUnavailable("named-pipe accept failed") from exc
        finally:
            with self._lock:
                if self._active_handle == handle:
                    self._active_handle = None
                if self._active_overlapped is overlapped:
                    self._active_overlapped = None
            if owns_handle:
                try:
                    _winapi.CloseHandle(handle)
                except OSError:
                    pass

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            overlapped = self._active_overlapped
            pending_handle = self._pending_handle
            self._pending_handle = None
        if overlapped is not None:
            try:
                overlapped.cancel()
            except OSError:
                pass
        if pending_handle is not None:
            try:
                _winapi.CloseHandle(pending_handle)
            except OSError:
                pass


def _connect_pipe(address: str, *, timeout: float) -> _MessagePipe:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise IpcTimeout("named-pipe connect timed out")
        milliseconds = max(1, min(math.ceil(remaining * 1000), 0xFFFFFFFE))
        try:
            _winapi.WaitNamedPipe(address, milliseconds)
        except OSError as exc:
            if getattr(exc, "winerror", None) in (
                _ERROR_FILE_NOT_FOUND,
                _ERROR_SEM_TIMEOUT,
                _ERROR_PIPE_BUSY,
            ):
                time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
                continue
            raise IpcUnavailable("cannot wait for broker named pipe") from exc

        try:
            handle = _winapi.CreateFile(
                address,
                _winapi.GENERIC_READ | _winapi.GENERIC_WRITE,
                0,
                _winapi.NULL,
                _winapi.OPEN_EXISTING,
                _winapi.FILE_FLAG_OVERLAPPED,
                _winapi.NULL,
            )
        except OSError as exc:
            winerror = getattr(exc, "winerror", None)
            if winerror == _ERROR_FILE_NOT_FOUND:
                raise IpcUnavailable("broker named pipe disappeared during connect") from exc
            if winerror in (_ERROR_SEM_TIMEOUT, _ERROR_PIPE_BUSY):
                time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
                continue
            raise IpcUnavailable("cannot connect to broker named pipe") from exc
        try:
            _winapi.SetNamedPipeHandleState(
                handle, _winapi.PIPE_READMODE_MESSAGE, None, None
            )
            _authorize_server_peer(handle)
            return _MessagePipe(handle)
        except BaseException:
            _winapi.CloseHandle(handle)
            raise


def _auth_proof(authkey: bytes, label: bytes, role: str, nonce: str) -> str:
    material = label + b"\0" + role.encode("utf-8") + b"\0" + nonce.encode("ascii")
    return hmac.new(authkey, material, hashlib.sha256).hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _send_auth(pipe: _MessagePipe, message: dict[str, Any], timeout: float) -> None:
    payload = _encode(message)
    if len(payload) > _AUTH_MESSAGE_LIMIT:
        raise IpcAuthenticationFailed("authentication message is too large")
    pipe.send(payload, timeout=timeout)


def _receive_auth(pipe: _MessagePipe, timeout: float) -> dict[str, Any]:
    try:
        value = _decode(pipe.receive(max_bytes=_AUTH_MESSAGE_LIMIT, timeout=timeout))
    except (EOFError, IpcUnavailable) as exc:
        if isinstance(exc, IpcTimeout):
            raise
        raise IpcAuthenticationFailed("named-pipe authentication failed") from exc
    if not isinstance(value, dict):
        raise IpcAuthenticationFailed("authentication message is malformed")
    return value


def _server_authenticate(
    pipe: _MessagePipe,
    *,
    authkey: bytes,
    peer_authorizer: Callable[[int], str],
    credential_role: str,
    allowed_roles: frozenset[str],
    credential_capabilities: frozenset[str],
    required_capability: str,
    timeout: float,
) -> None:
    hello = _receive_auth(pipe, timeout)
    role = hello.get("role")
    if (
        set(hello) != {"role", "type"}
        or hello.get("type") != "hello"
        or not isinstance(role, str)
    ):
        raise IpcAuthenticationFailed("authentication hello is malformed")
    peer_authorizer(pipe.handle)
    server_nonce = secrets.token_hex(32)
    _send_auth(pipe, {"nonce": server_nonce, "type": "challenge"}, timeout)
    response = _receive_auth(pipe, timeout)
    response_role = response.get("role")
    client_nonce = response.get("nonce")
    proof = response.get("proof")
    if (
        set(response) != {"nonce", "proof", "role", "type"}
        or response.get("type") != "client-auth"
        or not isinstance(response_role, str)
        or not _is_sha256_hex(client_nonce)
        or not _is_sha256_hex(proof)
    ):
        raise IpcAuthenticationFailed("authentication response is malformed")
    if response_role != role:
        raise IpcAuthenticationFailed("authentication role changed during handshake")
    expected = _auth_proof(authkey, b"obveri-client-v1", role, server_nonce)
    if not hmac.compare_digest(proof, expected):
        _send_auth(pipe, {"kind": "authentication", "type": "failure"}, timeout)
        raise IpcAuthenticationFailed("named-pipe authentication failed")
    if (
        role != credential_role
        or role not in allowed_roles
        or required_capability not in credential_capabilities
    ):
        _send_auth(pipe, {"kind": "authorization", "type": "failure"}, timeout)
        raise IpcAuthorizationFailed("named-pipe credential is not authorized")
    server_proof = _auth_proof(authkey, b"obveri-server-v1", role, client_nonce)
    _send_auth(pipe, {"proof": server_proof, "type": "welcome"}, timeout)


def _client_authenticate(
    pipe: _MessagePipe,
    *,
    authkey: bytes,
    credential_role: str,
    timeout: float,
) -> None:
    _send_auth(pipe, {"role": credential_role, "type": "hello"}, timeout)
    challenge = _receive_auth(pipe, timeout)
    server_nonce = challenge.get("nonce")
    if (
        set(challenge) != {"nonce", "type"}
        or challenge.get("type") != "challenge"
        or not _is_sha256_hex(server_nonce)
    ):
        raise IpcAuthenticationFailed("broker authentication challenge is malformed")
    client_nonce = secrets.token_hex(32)
    proof = _auth_proof(
        authkey, b"obveri-client-v1", credential_role, server_nonce
    )
    _send_auth(
        pipe,
        {
            "nonce": client_nonce,
            "proof": proof,
            "role": credential_role,
            "type": "client-auth",
        },
        timeout,
    )
    welcome = _receive_auth(pipe, timeout)
    if welcome.get("type") == "failure":
        if set(welcome) != {"kind", "type"}:
            raise IpcAuthenticationFailed("broker authentication failure is malformed")
        if welcome.get("kind") == "authorization":
            raise IpcAuthorizationFailed("named-pipe credential is not authorized")
        raise IpcAuthenticationFailed("named-pipe authentication failed")
    server_proof = welcome.get("proof")
    expected = _auth_proof(
        authkey, b"obveri-server-v1", credential_role, client_nonce
    )
    if (
        set(welcome) != {"proof", "type"}
        or welcome.get("type") != "welcome"
        or not _is_sha256_hex(server_proof)
        or not hmac.compare_digest(server_proof, expected)
    ):
        raise IpcAuthenticationFailed("broker authentication proof is invalid")


class AuthenticatedLocalServer:
    """One bounded, peer-verified request per secured named-pipe connection."""

    def __init__(
        self,
        address: str,
        *,
        authkey: bytes,
        handler: Callable[[Any], dict[str, Any]],
        credential_role: str = _DEFAULT_ROLE,
        allowed_roles: Collection[str] | None = None,
        credential_capabilities: Collection[str] = (_DEFAULT_CAPABILITY,),
        required_capability: str = _DEFAULT_CAPABILITY,
        accept_timeout: float = _DEFAULT_ACCEPT_TIMEOUT,
        io_timeout: float = _DEFAULT_IO_TIMEOUT,
        _peer_authorizer: Callable[[int], str] = _authorize_client_peer,
        _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        _validate_address(address)
        _validate_authkey(authkey)
        if not callable(handler):
            raise TypeError("handler must be callable")
        if not isinstance(credential_role, str) or not credential_role:
            raise ValueError("credential_role must be a non-empty string")
        roles = frozenset({credential_role} if allowed_roles is None else allowed_roles)
        capabilities = frozenset(credential_capabilities)
        if not all(isinstance(role, str) and role for role in roles):
            raise ValueError("allowed_roles must contain non-empty strings")
        if not all(isinstance(item, str) and item for item in capabilities):
            raise ValueError("credential_capabilities must contain non-empty strings")
        if not isinstance(required_capability, str) or not required_capability:
            raise ValueError("required_capability must be a non-empty string")
        if not callable(_peer_authorizer):
            raise TypeError("_peer_authorizer must be callable")
        self.address = address
        self._authkey = authkey
        self._handler = handler
        self._credential_role = credential_role
        self._allowed_roles = roles
        self._credential_capabilities = capabilities
        self._required_capability = required_capability
        self._io_timeout = _validate_timeout(io_timeout, "io_timeout")
        self._accept_timeout = _validate_timeout(accept_timeout, "accept_timeout")
        self._peer_authorizer = _peer_authorizer
        self._fault_hook = _fault_hook
        self._listener = _SecurePipeListener(
            address, accept_timeout=self._accept_timeout
        )
        self._active_connection: _MessagePipe | None = None
        self._connection_lock = threading.Lock()
        self._closed = False

    def serve(self, *, attempts: int | None = None, stop_event=None) -> None:
        if attempts is not None and (
            not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 1
        ):
            raise ValueError("attempts must be a positive integer or None")
        if stop_event is not None and not callable(getattr(stop_event, "is_set", None)):
            raise TypeError("stop_event must provide is_set()")
        attempted = 0
        while not self._closed and (attempts is None or attempted < attempts):
            if stop_event is not None and stop_event.is_set():
                return
            connection = self._listener.accept()
            if connection is None:
                continue
            attempted += 1
            with self._connection_lock:
                if self._closed:
                    connection.close()
                    return
                self._active_connection = connection
            try:
                try:
                    _server_authenticate(
                        connection,
                        authkey=self._authkey,
                        peer_authorizer=self._peer_authorizer,
                        credential_role=self._credential_role,
                        allowed_roles=self._allowed_roles,
                        credential_capabilities=self._credential_capabilities,
                        required_capability=self._required_capability,
                        timeout=self._io_timeout,
                    )
                    raw = connection.receive(
                        max_bytes=MAX_MESSAGE_BYTES, timeout=self._io_timeout
                    )
                    request = _decode(raw)
                    response = self._handler(request)
                    connection.send(_encode(response), timeout=self._io_timeout)
                    if self._fault_hook is not None:
                        action = request.get("action") if isinstance(request, dict) else None
                        self._fault_hook("after_response_send", {"action": action})
                except (
                    EOFError,
                    OSError,
                    IpcAuthenticationFailed,
                    IpcUnavailable,
                ):
                    continue
            finally:
                connection.close()
                with self._connection_lock:
                    if self._active_connection is connection:
                        self._active_connection = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._listener.close()
        with self._connection_lock:
            connection = self._active_connection
        if connection is not None:
            connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class AuthenticatedLocalClient:
    def __init__(
        self,
        address: str,
        *,
        authkey: bytes,
        credential_role: str = _DEFAULT_ROLE,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        io_timeout: float = _DEFAULT_IO_TIMEOUT,
    ) -> None:
        _validate_address(address)
        _validate_authkey(authkey)
        if not isinstance(credential_role, str) or not credential_role:
            raise ValueError("credential_role must be a non-empty string")
        self.address = address
        self._authkey = authkey
        self._credential_role = credential_role
        self._connect_timeout = _validate_timeout(connect_timeout, "connect_timeout")
        self._io_timeout = _validate_timeout(io_timeout, "io_timeout")

    def request(self, request: dict[str, Any]) -> dict[str, Any]:
        payload = _encode(request)
        connection = _connect_pipe(self.address, timeout=self._connect_timeout)
        try:
            _client_authenticate(
                connection,
                authkey=self._authkey,
                credential_role=self._credential_role,
                timeout=self._io_timeout,
            )
            connection.send(payload, timeout=self._io_timeout)
            raw = connection.receive(
                max_bytes=MAX_MESSAGE_BYTES, timeout=self._io_timeout
            )
        except IpcAuthorizationFailed:
            raise
        except IpcAuthenticationFailed:
            raise
        except IpcTimeout:
            raise
        except (EOFError, OSError, IpcUnavailable) as exc:
            raise IpcUnavailable("broker closed the named-pipe connection") from exc
        finally:
            connection.close()
        response = _decode(raw)
        if not isinstance(response, dict):
            raise IpcUnavailable("broker response must be a JSON object")
        return response
