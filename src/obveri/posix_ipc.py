"""Hardened local IPC for macOS and Linux using Unix Domain Sockets and canonical JSON.

Security properties (parallel to Windows Named Pipes in `ipc.py`):
- Socket resides in an owner-only (`0700`) directory with `0600` file permissions.
- Refuses symlinks or non-socket stale files before binding.
- Verifies peer effective UID via kernel credentials (`SO_PEERCRED` on Linux,
  `getpeereid` on macOS) before completing authentication.
- Performs the exact same mutual HMAC-SHA256 challenge-response handshake,
  role/capability authorization gate, strict JSON decoding (no duplicate keys
  or non-finite floats), bounded message sizes, and bounded I/O timeouts.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import math
import os
import secrets
import select
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any, Self

from .ipc import (
    MAX_MESSAGE_BYTES,
    IpcAuthenticationFailed,
    IpcAuthorizationFailed,
    IpcIntegrityFailure,
    IpcMessageTooLarge,
    IpcTimeout,
    IpcUnavailable,
)
from .strict_json import loads_strict

_DEFAULT_CONNECT_TIMEOUT = 5.0
_DEFAULT_ACCEPT_TIMEOUT = 0.2
_DEFAULT_IO_TIMEOUT = 5.0
_DEFAULT_ROLE = "local-operator"
_DEFAULT_CAPABILITY = "broker.request"
_AUTH_MESSAGE_LIMIT = 4096
_MAX_UNIX_PATH_BYTES = 100  # macOS sun_path is 104 bytes including NUL


def unix_socket_path(state_directory: str | Path) -> Path:
    """Return a deterministic Unix socket path that fits within macOS/Linux sun_path limits."""
    directory = Path(state_directory).expanduser().absolute()
    candidate = directory / "broker.sock"
    if len(os.fsencode(candidate)) <= _MAX_UNIX_PATH_BYTES:
        return candidate
    digest = hashlib.sha256(os.fsencode(directory)).hexdigest()[:24]
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()
    fallback_dir = Path(runtime_dir).expanduser().absolute() / f"obveri-{os.geteuid() if hasattr(os, 'geteuid') else 'user'}"
    return fallback_dir / f"b-{digest}.sock"


def _validate_timeout(value: float, *, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive finite number")
    return float(value)


def _validate_authkey(authkey: bytes) -> bytes:
    if not isinstance(authkey, bytes) or len(authkey) != 32:
        raise ValueError("authkey must be exactly 32 bytes")
    return authkey


def _encode(value: dict[str, Any]) -> bytes:
    if not isinstance(value, dict):
        raise ValueError("IPC payload must be a JSON object")
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise IpcMessageTooLarge("IPC message exceeds maximum size")
    return encoded


def _decode(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_MESSAGE_BYTES:
        raise IpcMessageTooLarge("IPC message exceeds maximum size")
    try:
        value = loads_strict(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise IpcUnavailable("IPC payload is not valid strict JSON") from exc
    if not isinstance(value, dict):
        raise IpcUnavailable("IPC payload must be a JSON object")
    return value


def _auth_proof(authkey: bytes, label: bytes, role: str, nonce: str) -> str:
    material = label + b"\0" + role.encode("utf-8") + b"\0" + nonce.encode("ascii")
    return hmac.new(authkey, material, hashlib.sha256).hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def get_unix_peer_uid(sock: socket.socket) -> int:
    """Return the kernel-verified effective UID of the connected Unix domain socket peer."""
    if sys.platform.startswith("linux"):
        so_peercred = getattr(socket, "SO_PEERCRED", 17)
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    if sys.platform == "darwin":
        libc = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
        euid = ctypes.c_uint32()
        egid = ctypes.c_uint32()
        rc = libc.getpeereid(sock.fileno(), ctypes.byref(euid), ctypes.byref(egid))
        if rc != 0:
            err = ctypes.get_errno()
            raise IpcAuthorizationFailed(f"getpeereid failed with errno {err}")
        return int(euid.value)
    raise IpcAuthorizationFailed(
        f"kernel peer UID verification is unsupported on platform {sys.platform}"
    )


def authorize_unix_peer(
    sock: socket.socket,
    *,
    expected_uid: int | None = None,
    peer_uid_reader: Callable[[socket.socket], int] = get_unix_peer_uid,
) -> int:
    """Fail closed unless the Unix socket peer matches the authorized current UID."""
    target_uid = os.geteuid() if expected_uid is None else expected_uid
    try:
        peer_uid = peer_uid_reader(sock)
    except IpcAuthorizationFailed:
        raise
    except OSError as exc:
        raise IpcAuthorizationFailed("cannot verify Unix socket peer credentials") from exc
    if type(peer_uid) is not int or peer_uid != target_uid:
        raise IpcAuthorizationFailed(
            f"Unix socket peer UID {peer_uid} is not authorized (expected {target_uid})"
        )
    return peer_uid


class _FramedUnixChannel:
    """Length-prefixed canonical JSON framing over a connected AF_UNIX socket."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._closed = False

    def _recv_exact(self, count: int, *, deadline: float) -> bytes:
        chunks: list[bytes] = []
        remaining = count
        while remaining > 0:
            left = deadline - time.monotonic()
            if left <= 0:
                raise IpcTimeout("IPC receive timed out")
            self.sock.settimeout(left)
            try:
                chunk = self.sock.recv(remaining)
            except TimeoutError as exc:
                raise IpcTimeout("IPC receive timed out") from exc
            except OSError as exc:
                raise IpcUnavailable(f"IPC receive failed: {exc}") from exc
            if not chunk:
                raise EOFError("IPC peer closed the connection")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def send(self, payload: bytes, *, timeout: float) -> None:
        if len(payload) > MAX_MESSAGE_BYTES:
            raise IpcMessageTooLarge("IPC message exceeds maximum size")
        frame = struct.pack("!I", len(payload)) + payload
        deadline = time.monotonic() + timeout
        view = memoryview(frame)
        sent = 0
        while sent < len(frame):
            left = deadline - time.monotonic()
            if left <= 0:
                raise IpcTimeout("IPC send timed out")
            self.sock.settimeout(left)
            try:
                written = self.sock.send(view[sent:])
            except TimeoutError as exc:
                raise IpcTimeout("IPC send timed out") from exc
            except OSError as exc:
                raise IpcUnavailable(f"IPC send failed: {exc}") from exc
            if written <= 0:
                raise IpcUnavailable("IPC socket closed during send")
            sent += written

    def receive(self, *, max_bytes: int, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        header = self._recv_exact(4, deadline=deadline)
        (size,) = struct.unpack("!I", header)
        if size == 0:
            raise IpcUnavailable("IPC message frame is empty")
        if size > max_bytes:
            raise IpcMessageTooLarge("IPC message exceeds maximum size")
        return self._recv_exact(size, deadline=deadline)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.sock.close()
        except OSError:
            pass


def _send_auth(chan: _FramedUnixChannel, message: dict[str, Any], timeout: float) -> None:
    payload = _encode(message)
    if len(payload) > _AUTH_MESSAGE_LIMIT:
        raise IpcAuthenticationFailed("authentication message is too large")
    chan.send(payload, timeout=timeout)


def _receive_auth(chan: _FramedUnixChannel, timeout: float) -> dict[str, Any]:
    try:
        value = _decode(chan.receive(max_bytes=_AUTH_MESSAGE_LIMIT, timeout=timeout))
    except (EOFError, IpcUnavailable) as exc:
        if isinstance(exc, IpcTimeout):
            raise
        raise IpcAuthenticationFailed("unix-socket authentication failed") from exc
    if not isinstance(value, dict):
        raise IpcAuthenticationFailed("authentication message is malformed")
    return value


def _server_authenticate(
    chan: _FramedUnixChannel,
    *,
    authkey: bytes,
    peer_authorizer: Callable[[socket.socket], int],
    credential_role: str,
    allowed_roles: frozenset[str],
    credential_capabilities: frozenset[str],
    required_capability: str,
    timeout: float,
) -> None:
    hello = _receive_auth(chan, timeout)
    role = hello.get("role")
    if (
        set(hello) != {"role", "type"}
        or hello.get("type") != "hello"
        or not isinstance(role, str)
    ):
        raise IpcAuthenticationFailed("authentication hello is malformed")
    peer_authorizer(chan.sock)
    server_nonce = secrets.token_hex(32)
    _send_auth(chan, {"nonce": server_nonce, "type": "challenge"}, timeout)
    response = _receive_auth(chan, timeout)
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
        _send_auth(chan, {"kind": "authentication", "type": "failure"}, timeout)
        raise IpcAuthenticationFailed("unix-socket authentication failed")
    if (
        role != credential_role
        or role not in allowed_roles
        or required_capability not in credential_capabilities
    ):
        _send_auth(chan, {"kind": "authorization", "type": "failure"}, timeout)
        raise IpcAuthorizationFailed("unix-socket credential is not authorized")
    server_proof = _auth_proof(authkey, b"obveri-server-v1", role, client_nonce)
    _send_auth(chan, {"proof": server_proof, "type": "welcome"}, timeout)


def _client_authenticate(
    chan: _FramedUnixChannel,
    *,
    authkey: bytes,
    credential_role: str,
    timeout: float,
) -> None:
    _send_auth(chan, {"role": credential_role, "type": "hello"}, timeout)
    challenge = _receive_auth(chan, timeout)
    server_nonce = challenge.get("nonce")
    if (
        set(challenge) != {"nonce", "type"}
        or challenge.get("type") != "challenge"
        or not _is_sha256_hex(server_nonce)
    ):
        raise IpcAuthenticationFailed("broker authentication challenge is malformed")
    client_nonce = secrets.token_hex(32)
    proof = _auth_proof(authkey, b"obveri-client-v1", credential_role, server_nonce)
    _send_auth(
        chan,
        {
            "nonce": client_nonce,
            "proof": proof,
            "role": credential_role,
            "type": "client-auth",
        },
        timeout,
    )
    welcome = _receive_auth(chan, timeout)
    if welcome.get("type") == "failure":
        if set(welcome) != {"kind", "type"}:
            raise IpcAuthenticationFailed("broker authentication failure is malformed")
        if welcome.get("kind") == "authorization":
            raise IpcAuthorizationFailed("unix-socket credential is not authorized")
        raise IpcAuthenticationFailed("unix-socket authentication failed")
    server_proof = welcome.get("proof")
    expected = _auth_proof(authkey, b"obveri-server-v1", credential_role, client_nonce)
    if (
        set(welcome) != {"proof", "type"}
        or welcome.get("type") != "welcome"
        or not _is_sha256_hex(server_proof)
        or not hmac.compare_digest(server_proof, expected)
    ):
        raise IpcAuthenticationFailed("broker authentication proof is invalid")


def _prepare_socket_path(sock_path: Path) -> None:
    parent = sock_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    os.chmod(parent, 0o700)
    parent_stat = parent.lstat()
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        raise IpcUnavailable("Unix socket parent must be a real directory")
    if hasattr(os, "geteuid") and parent_stat.st_uid != os.geteuid():
        raise IpcUnavailable("Unix socket parent is not owned by the current user")
    if parent_stat.st_mode & 0o077:
        raise IpcUnavailable("Unix socket parent permissions must not allow group/other access")
    if sock_path.exists() or sock_path.is_symlink():
        existing = sock_path.lstat()
        if not stat.S_ISSOCK(existing.st_mode):
            raise IpcUnavailable("refusing to overwrite non-socket file at broker socket path")
        if hasattr(os, "geteuid") and existing.st_uid != os.geteuid():
            raise IpcUnavailable("refusing to unlink socket owned by another user")
        sock_path.unlink()


class PosixLocalServer:
    """One bounded, peer-UID-verified request per secured Unix domain socket connection."""

    def __init__(
        self,
        address: str | Path,
        *,
        authkey: bytes,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        accept_timeout: float = _DEFAULT_ACCEPT_TIMEOUT,
        io_timeout: float = _DEFAULT_IO_TIMEOUT,
        credential_role: str = _DEFAULT_ROLE,
        allowed_roles: Collection[str] = (_DEFAULT_ROLE,),
        credential_capabilities: Collection[str] = (_DEFAULT_CAPABILITY,),
        required_capability: str = _DEFAULT_CAPABILITY,
        peer_authorizer: Callable[[socket.socket], int] = authorize_unix_peer,
        _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise IpcUnavailable("AF_UNIX sockets are unavailable on this platform")
        self.address = Path(address)
        self._authkey = _validate_authkey(authkey)
        self._handler = handler
        self._accept_timeout = _validate_timeout(accept_timeout, name="accept_timeout")
        self._io_timeout = _validate_timeout(io_timeout, name="io_timeout")
        self._credential_role = credential_role
        self._allowed_roles = frozenset(allowed_roles)
        self._credential_capabilities = frozenset(credential_capabilities)
        self._required_capability = required_capability
        self._peer_authorizer = peer_authorizer
        self._fault_hook = _fault_hook
        self._closed = False
        self._lock = threading.Lock()

        _prepare_socket_path(self.address)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(self.address))
            os.chmod(self.address, 0o600)
            sock.listen(16)
            sock.setblocking(False)
        except OSError as exc:
            sock.close()
            raise IpcUnavailable(f"failed to bind Unix socket {self.address}: {exc}") from exc
        self._listener = sock

    def serve(self, *, attempts: int | None = None, stop_event=None) -> None:
        if attempts is not None and (
            not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 1
        ):
            raise ValueError("attempts must be a positive integer")
        served = 0
        while not self._closed:
            if stop_event is not None and stop_event.is_set():
                return
            if attempts is not None and served >= attempts:
                return
            try:
                readable, _, _ = select.select([self._listener], [], [], self._accept_timeout)
            except (OSError, ValueError):
                if self._closed:
                    return
                raise
            if not readable:
                continue
            try:
                conn, _ = self._listener.accept()
            except OSError:
                if self._closed:
                    return
                continue
            served += 1
            channel = _FramedUnixChannel(conn)
            try:
                _server_authenticate(
                    channel,
                    authkey=self._authkey,
                    peer_authorizer=self._peer_authorizer,
                    credential_role=self._credential_role,
                    allowed_roles=self._allowed_roles,
                    credential_capabilities=self._credential_capabilities,
                    required_capability=self._required_capability,
                    timeout=self._io_timeout,
                )
                raw = channel.receive(max_bytes=MAX_MESSAGE_BYTES, timeout=self._io_timeout)
                request = _decode(raw)
                response = self._handler(request)
                encoded = _encode(response)
                if self._fault_hook is not None:
                    self._fault_hook("before_ipc_reply", {"action": request.get("action")})
                channel.send(encoded, timeout=self._io_timeout)
            except IpcIntegrityFailure:
                raise
            except (EOFError, IpcUnavailable, ValueError):
                pass
            finally:
                channel.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            self._listener.close()
        except OSError:
            pass
        try:
            if self.address.exists() and stat.S_ISSOCK(self.address.lstat().st_mode):
                self.address.unlink()
        except OSError:
            pass

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class PosixLocalClient:
    """One bounded, peer-UID-verified request over a secured Unix domain socket."""

    def __init__(
        self,
        address: str | Path,
        *,
        authkey: bytes,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        io_timeout: float = _DEFAULT_IO_TIMEOUT,
        credential_role: str = _DEFAULT_ROLE,
        peer_authorizer: Callable[[socket.socket], int] = authorize_unix_peer,
    ) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise IpcUnavailable("AF_UNIX sockets are unavailable on this platform")
        self.address = Path(address)
        self._authkey = _validate_authkey(authkey)
        self._connect_timeout = _validate_timeout(connect_timeout, name="connect_timeout")
        self._io_timeout = _validate_timeout(io_timeout, name="io_timeout")
        self._credential_role = credential_role
        self._peer_authorizer = peer_authorizer

    def request(self, request: dict[str, Any]) -> dict[str, Any]:
        payload = _encode(request)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._connect_timeout)
        try:
            sock.connect(str(self.address))
        except TimeoutError as exc:
            sock.close()
            raise IpcTimeout("Unix socket connect timed out") from exc
        except OSError as exc:
            sock.close()
            raise IpcUnavailable(f"failed to connect to Unix socket {self.address}: {exc}") from exc
        channel = _FramedUnixChannel(sock)
        try:
            self._peer_authorizer(sock)
            _client_authenticate(
                channel,
                authkey=self._authkey,
                credential_role=self._credential_role,
                timeout=self._io_timeout,
            )
            channel.send(payload, timeout=self._io_timeout)
            raw = channel.receive(max_bytes=MAX_MESSAGE_BYTES, timeout=self._io_timeout)
            return _decode(raw)
        except EOFError as exc:
            raise IpcUnavailable("broker closed the connection before replying") from exc
        finally:
            channel.close()
