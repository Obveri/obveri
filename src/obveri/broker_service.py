"""Composition root for the small Windows Golden Path broker service."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Self

from .broker import PROTOCOL_VERSION, BrokerCore
from .broker_actions import GoldenPathActions
from .broker_state import (
    BrokerStateStore,
    BrokerStateUnavailable,
    protect_secret,
    unprotect_secret,
)
from .ipc import AuthenticatedLocalClient, AuthenticatedLocalServer
from .posix_ipc import PosixLocalClient, PosixLocalServer, unix_socket_path
from .posix_runtime import PosixProcessGroupRuntime
from .registry import Registry, RegistryUnavailable
from .strict_json import loads_strict
from .windows_runtime import WindowsJobRuntime

_CREDENTIAL_KEYS = frozenset({"format_version", "protected_authkey"})


def _canonical_state_directory(directory: str | Path) -> Path:
    return Path(directory).expanduser().absolute()


def _state_identity(directory: Path) -> str:
    return hashlib.sha256(str(directory).casefold().encode("utf-8")).hexdigest()


def _pipe_address(directory: Path) -> str:
    return rf"\\.\pipe\obveri-{_state_identity(directory)[:32]}"


def _credential_purpose(directory: Path) -> str:
    return "obveri-ipc-auth:" + _state_identity(directory)


def _credential_path(directory: Path) -> Path:
    return directory / "ipc-auth.json"


def _load_authkey(directory: Path, *, create: bool) -> bytes:
    path = _credential_path(directory)
    if not path.exists():
        if not create:
            raise BrokerStateUnavailable("broker IPC credentials are unavailable")
        authkey = secrets.token_bytes(32)
        document = {
            "format_version": 1,
            "protected_authkey": protect_secret(
                authkey, purpose=_credential_purpose(directory)
            ),
        }
        raw = (
            json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        temporary = directory / f".ipc-auth-{secrets.token_hex(16)}.tmp"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    try:
        document = loads_strict(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise BrokerStateUnavailable("broker IPC credentials are corrupt") from exc
    if (
        not isinstance(document, dict)
        or set(document) != _CREDENTIAL_KEYS
        or document["format_version"] != 1
        or not isinstance(document["protected_authkey"], str)
    ):
        raise BrokerStateUnavailable("broker IPC credentials are invalid")
    authkey = unprotect_secret(
        document["protected_authkey"], purpose=_credential_purpose(directory)
    )
    if len(authkey) != 32:
        raise BrokerStateUnavailable("broker IPC authentication key is invalid")
    return authkey


class BrokerClient:
    def __init__(self, transport: AuthenticatedLocalClient | PosixLocalClient) -> None:
        self._transport = transport

    @classmethod
    def open(cls, state_directory: str | Path) -> BrokerClient:
        directory = _canonical_state_directory(state_directory)
        authkey = _load_authkey(directory, create=False)
        if sys.platform == "win32":
            return cls(AuthenticatedLocalClient(_pipe_address(directory), authkey=authkey))
        return cls(PosixLocalClient(unix_socket_path(directory), authkey=authkey))

    def call(
        self, *, request_id: str, action: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return self._transport.request(
            {
                "protocol_version": PROTOCOL_VERSION,
                "request_id": request_id,
                "action": action,
                "payload": payload,
            }
        )


class BrokerService:
    def __init__(
        self,
        *,
        state: BrokerStateStore,
        registry: Registry,
        runtime: WindowsJobRuntime | PosixProcessGroupRuntime,
        server: AuthenticatedLocalServer | PosixLocalServer,
    ) -> None:
        self.state = state
        self.registry = registry
        self.runtime = runtime
        self.server = server
        self._closed = False

    @classmethod
    def open(
        cls,
        *,
        registry_path: str | Path,
        state_directory: str | Path,
        attached_stdio: bool = False,
        _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> BrokerService:
        directory = _canonical_state_directory(state_directory)
        epoch = secrets.token_hex(16)
        state = BrokerStateStore.open(directory, broker_epoch=epoch)

        registry = None
        runtime = None
        server = None
        try:
            authkey = _load_authkey(directory, create=True)
            registry = Registry.open(registry_path)
            journal_mode = registry.connection.execute("PRAGMA journal_mode = WAL").fetchone()
            if journal_mode is None or str(journal_mode[0]).casefold() != "wal":
                raise RegistryUnavailable("broker registry requires WAL journal mode")
            runtime = (
                WindowsJobRuntime(attached_stdio=attached_stdio)
                if sys.platform == "win32"
                else PosixProcessGroupRuntime(attached_stdio=attached_stdio)
            )
            actions = GoldenPathActions(
                registry=registry,
                state=state,
                runtime=runtime,
                _fault_hook=_fault_hook,
            )
            core = BrokerCore(
                actions=actions.action_map(), broker_epoch=epoch, journal=state,
                unjournaled_actions={"probe"},
                _fault_hook=_fault_hook,
            )
            server = (
                AuthenticatedLocalServer(
                    _pipe_address(directory), authkey=authkey, handler=core.handle,
                    _fault_hook=_fault_hook,
                )
                if sys.platform == "win32"
                else PosixLocalServer(
                    unix_socket_path(directory), authkey=authkey, handler=core.handle,
                    _fault_hook=_fault_hook,
                )
            )
            return cls(
                state=state,
                registry=registry,
                runtime=runtime,
                server=server,
            )
        except BaseException:
            for component in (server, runtime, registry, state):
                if component is None:
                    continue
                try:
                    component.close()
                except BaseException:  # noqa: BLE001, S112 - preserve primary failure
                    continue
            raise

    def serve(self, *, attempts: int | None = None, stop_event=None) -> None:
        self.server.serve(attempts=attempts, stop_event=stop_event)

    def close(self) -> None:
        if self._closed:
            return
        failures: list[BaseException] = []
        try:
            self.server.close()
        except BaseException as exc:  # noqa: BLE001 - continue native cleanup
            failures.append(exc)
        try:
            self.runtime.close()
        except BaseException as exc:  # noqa: BLE001 - retain durable authority
            failures.append(exc)
            raise RuntimeError("broker service close failed") from failures[0]
        for close in (self.registry.close, self.state.close):
            try:
                close()
            except BaseException as exc:  # noqa: BLE001 - close remaining authority
                failures.append(exc)
        if failures:
            raise RuntimeError("broker service close failed") from failures[0]
        self._closed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        if exc is None:
            self.close()
            return
        try:
            self.close()
        except BaseException as cleanup_error:  # noqa: BLE001 - preserve body failure
            exc.add_note(f"broker service cleanup also failed: {cleanup_error!r}")
