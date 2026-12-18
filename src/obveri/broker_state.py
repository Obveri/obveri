"""Fail-closed local state and singleton ownership for the broker."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any, BinaryIO, Self

from .strict_json import loads_strict

_STATE_KEYS = frozenset({"format_version", "broker_epoch", "requests", "leases"})
_REQUEST_KEYS = frozenset({"fingerprint", "status", "response"})
_LEGACY_LEASE_CONTROL_KEYS = frozenset(
    {"ownership_token", "fence_generation", "containment_id", "pid"}
)
_LEASE_CONTROL_KEYS = _LEGACY_LEASE_CONTROL_KEYS | {
    "release_state",
    "receipt_digest",
    "receipt_path",
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class BrokerStateUnavailable(RuntimeError):
    """Broker state cannot be parsed or trusted."""


class BrokerAlreadyRunning(BrokerStateUnavailable):
    """Another broker owns the state directory singleton lock."""


def _dpapi(value: bytes, *, purpose: str, decrypt: bool) -> bytes:
    if sys.platform != "win32":
        raise BrokerStateUnavailable("DPAPI secret protection requires Windows")
    if not isinstance(value, bytes) or not value:
        raise BrokerStateUnavailable("secret payload is invalid")
    if not isinstance(purpose, str) or not purpose:
        raise BrokerStateUnavailable("secret purpose is invalid")

    import ctypes
    from ctypes import wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    def make_blob(data: bytes) -> tuple[DataBlob, Any]:
        buffer = ctypes.create_string_buffer(data)
        return (
            DataBlob(
                len(data),
                ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)),
            ),
            buffer,
        )

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    function = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    function.argtypes = [
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    function.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    entropy = hashlib.sha256(("obveri:" + purpose).encode("utf-8")).digest()
    input_blob, input_buffer = make_blob(value)
    entropy_blob, entropy_buffer = make_blob(entropy)
    output_blob = DataBlob()
    description = ctypes.c_void_p()
    args = (
        ctypes.byref(input_blob),
        ctypes.byref(description) if decrypt else None,
        ctypes.byref(entropy_blob),
        None,
        None,
        0x1,
        ctypes.byref(output_blob),
    )
    try:
        if not function(*args):
            error = ctypes.get_last_error()
            raise BrokerStateUnavailable(f"DPAPI secret operation failed ({error})")
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        # Keep input/entropy buffers alive through the native call.
        _ = input_buffer, entropy_buffer
        if output_blob.pbData:
            kernel32.LocalFree(output_blob.pbData)
        if description.value:
            kernel32.LocalFree(description)


def _posix_master_key_path() -> Path:
    override = (os.environ.get("OBVERI_POSIX_KEY_PATH") or "").strip()
    if override:
        return Path(override).expanduser().absolute()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Obveri" / ".local-key"
    xdg_state = (os.environ.get("XDG_STATE_HOME") or "").strip()
    base = Path(xdg_state).expanduser().absolute() if xdg_state else Path.home() / ".local" / "state"
    return base / "obveri" / ".local-key"


def _load_posix_master_key(*, create: bool) -> bytes:
    path = _posix_master_key_path()
    parent = path.parent
    if create:
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
    if not parent.exists():
        raise BrokerStateUnavailable("POSIX local secret key directory is unavailable")
    parent_st = parent.lstat()
    if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
        raise BrokerStateUnavailable("POSIX local secret key parent must be a real directory")
    if hasattr(os, "geteuid") and parent_st.st_uid != os.geteuid():
        raise BrokerStateUnavailable("POSIX local secret key directory has unexpected owner")
    if parent_st.st_mode & 0o077:
        raise BrokerStateUnavailable("POSIX local secret key directory permissions are too broad")

    if not path.exists():
        if not create:
            raise BrokerStateUnavailable("POSIX local secret key is unavailable")
        key = secrets.token_bytes(32)
        tmp = parent / f".local-key-{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        finally:
            tmp.unlink(missing_ok=True)
    key_st = path.lstat()
    if stat.S_ISLNK(key_st.st_mode) or not stat.S_ISREG(key_st.st_mode):
        raise BrokerStateUnavailable("POSIX local secret key must be a regular file")
    if hasattr(os, "geteuid") and key_st.st_uid != os.geteuid():
        raise BrokerStateUnavailable("POSIX local secret key has unexpected owner")
    if key_st.st_mode & 0o077:
        raise BrokerStateUnavailable("POSIX local secret key permissions are too broad")
    key = path.read_bytes()
    if len(key) != 32:
        raise BrokerStateUnavailable("POSIX local secret key is invalid")
    return key


def _posix_keystream(master_key: bytes, *, purpose: str, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    purpose_bytes = purpose.encode("utf-8")
    while len(out) < length:
        block = hashlib.sha256(
            master_key + b"\0obveri-posix-enc-v1\0" + purpose_bytes + b"\0" + nonce + counter.to_bytes(4, "big")
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _posix_mac(master_key: bytes, *, purpose: str, nonce: bytes, ciphertext: bytes) -> bytes:
    mac_key = hmac.new(master_key, b"obveri-posix-mac-key-v1", hashlib.sha256).digest()
    return hmac.new(
        mac_key,
        b"obveri-posix-mac-v1\0" + purpose.encode("utf-8") + b"\0" + nonce + ciphertext,
        hashlib.sha256,
    ).digest()


def _protect_posix_secret(secret: bytes, *, purpose: str) -> str:
    if not isinstance(secret, bytes) or not secret:
        raise BrokerStateUnavailable("secret payload is invalid")
    if not isinstance(purpose, str) or not purpose:
        raise BrokerStateUnavailable("secret purpose is invalid")
    master_key = _load_posix_master_key(create=True)
    nonce = secrets.token_bytes(16)
    stream = _posix_keystream(master_key, purpose=purpose, nonce=nonce, length=len(secret))
    ciphertext = bytes(a ^ b for a, b in zip(secret, stream))
    tag = _posix_mac(master_key, purpose=purpose, nonce=nonce, ciphertext=ciphertext)
    return "posix-local-v1:" + base64.b64encode(nonce + ciphertext + tag).decode("ascii")


def _unprotect_posix_secret(protected: str, *, purpose: str) -> bytes:
    if not isinstance(protected, str) or not protected.startswith("posix-local-v1:"):
        raise BrokerStateUnavailable("protected secret envelope is invalid")
    if not isinstance(purpose, str) or not purpose:
        raise BrokerStateUnavailable("secret purpose is invalid")
    try:
        raw = base64.b64decode(protected.removeprefix("posix-local-v1:"), validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise BrokerStateUnavailable("protected secret encoding is invalid") from exc
    if len(raw) <= 48:
        raise BrokerStateUnavailable("protected secret payload is truncated")
    nonce = raw[:16]
    tag = raw[-32:]
    ciphertext = raw[16:-32]
    master_key = _load_posix_master_key(create=False)
    expected = _posix_mac(master_key, purpose=purpose, nonce=nonce, ciphertext=ciphertext)
    if not hmac.compare_digest(tag, expected):
        raise BrokerStateUnavailable("protected secret integrity check failed")
    stream = _posix_keystream(master_key, purpose=purpose, nonce=nonce, length=len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def protect_secret(secret: bytes, *, purpose: str) -> str:
    if sys.platform == "win32":
        protected = _dpapi(secret, purpose=purpose, decrypt=False)
        return "dpapi-v1:" + base64.b64encode(protected).decode("ascii")
    return _protect_posix_secret(secret, purpose=purpose)


def unprotect_secret(protected: str, *, purpose: str) -> bytes:
    if sys.platform == "win32":
        if not isinstance(protected, str) or not protected.startswith("dpapi-v1:"):
            raise BrokerStateUnavailable("protected secret envelope is invalid")
        try:
            payload = base64.b64decode(protected.removeprefix("dpapi-v1:"), validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise BrokerStateUnavailable("protected secret encoding is invalid") from exc
        return _dpapi(payload, purpose=purpose, decrypt=True)
    return _unprotect_posix_secret(protected, purpose=purpose)


def _canonical_json(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def _lock(file: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise BrokerAlreadyRunning("broker singleton is already held") from exc
    else:
        import fcntl

        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise BrokerAlreadyRunning("broker singleton is already held") from exc


def _unlock(file: BinaryIO) -> None:
    if file.closed:
        return
    if os.name == "nt":
        import msvcrt

        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:
        import fcntl

        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass


def _validate_state(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != _STATE_KEYS:
        raise BrokerStateUnavailable("broker state envelope is invalid")
    if type(value["format_version"]) is not int or value["format_version"] != 1:
        raise BrokerStateUnavailable("broker state version is unsupported")
    epoch = value["broker_epoch"]
    if not isinstance(epoch, str) or not 8 <= len(epoch) <= 128:
        raise BrokerStateUnavailable("broker epoch is invalid")
    requests = value["requests"]
    leases = value["leases"]
    if not isinstance(requests, dict) or not isinstance(leases, dict):
        raise BrokerStateUnavailable("broker state collections are invalid")
    for request_id, entry in requests.items():
        if (
            not isinstance(request_id, str)
            or not isinstance(entry, dict)
            or set(entry) != _REQUEST_KEYS
            or not isinstance(entry["fingerprint"], str)
            or not _SHA256.fullmatch(entry["fingerprint"])
            or entry["status"] not in {"PENDING", "COMPLETED"}
            or (entry["status"] == "PENDING" and entry["response"] is not None)
            or (
                entry["status"] == "COMPLETED"
                and not isinstance(entry["response"], dict)
            )
        ):
            raise BrokerStateUnavailable("broker request journal is invalid")
        if entry["response"] is not None:
            try:
                _canonical_json(entry["response"])
            except (TypeError, ValueError) as exc:
                raise BrokerStateUnavailable(
                    "broker response is not canonical JSON"
                ) from exc
    for lease_id, lease in leases.items():
        valid_secret_prefixes = ("dpapi-v1:",) if sys.platform == "win32" else ("dpapi-v1:", "posix-local-v1:")
        valid_containment_prefixes = ("windows-job:",) if sys.platform == "win32" else ("windows-job:", "posix-pgid:")
        if (
            not isinstance(lease_id, str)
            or not lease_id
            or not isinstance(lease, dict)
            or set(lease) not in {_LEGACY_LEASE_CONTROL_KEYS, _LEASE_CONTROL_KEYS}
            or not isinstance(lease["ownership_token"], str)
            or not lease["ownership_token"].startswith(valid_secret_prefixes)
            or not isinstance(lease["fence_generation"], int)
            or isinstance(lease["fence_generation"], bool)
            or lease["fence_generation"] < 1
            or not isinstance(lease["containment_id"], str)
            or not lease["containment_id"].startswith(valid_containment_prefixes)
            or not isinstance(lease["pid"], int)
            or isinstance(lease["pid"], bool)
            or lease["pid"] < 1
        ):
            raise BrokerStateUnavailable("broker lease state is invalid")
        if set(lease) == _LEASE_CONTROL_KEYS:
            release_state = lease["release_state"]
            receipt_digest = lease["receipt_digest"]
            receipt_path = lease["receipt_path"]
            if (
                release_state not in {"OWNED", "LOST", "RELEASE_PENDING"}
                or (release_state in {"OWNED", "LOST"} and receipt_digest is not None)
                or (release_state in {"OWNED", "LOST"} and receipt_path is not None)
                or (
                    receipt_digest is not None
                    and (
                        not isinstance(receipt_digest, str)
                        or not _SHA256.fullmatch(receipt_digest)
                    )
                )
                or (receipt_path is not None and not isinstance(receipt_path, str))
                or ((receipt_digest is None) != (receipt_path is None))
            ):
                raise BrokerStateUnavailable("broker lease release state is invalid")
    return value


def _reject_reparse_path(path: Path) -> None:
    current = path
    while True:
        if current.exists():
            try:
                attributes = getattr(os.lstat(current), "st_file_attributes", 0)
            except OSError as exc:
                raise BrokerStateUnavailable(
                    "broker state path cannot be attested"
                ) from exc
            if attributes.__and__(1024):
                raise BrokerStateUnavailable(
                    "broker state path crosses a reparse point"
                )
        if current.parent == current:
            return
        current = current.parent


class BrokerStateStore:
    """Own the broker singleton and atomically persist its small control journal."""

    def __init__(
        self,
        *,
        directory: Path,
        lock_file: BinaryIO,
        state: dict[str, Any],
    ) -> None:
        self.directory = directory
        self.path = directory / "broker-state.json"
        self._lock_file = lock_file
        self._state = state
        self._closed = False

    @classmethod
    def open(
        cls, directory: str | Path, *, broker_epoch: str | None = None
    ) -> BrokerStateStore:
        directory = Path(directory).expanduser().absolute()
        _reject_reparse_path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        _reject_reparse_path(directory)
        if os.name != "nt":
            os.chmod(directory, 0o700)
        lock_path = directory / "broker.lock"
        lock_file = lock_path.open("a+b")
        try:
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"0")
                lock_file.flush()
                os.fsync(lock_file.fileno())
            _lock(lock_file)
            epoch = broker_epoch or secrets.token_hex(16)
            if not isinstance(epoch, str) or not 8 <= len(epoch) <= 128:
                raise BrokerStateUnavailable("broker epoch is invalid")
            state_path = directory / "broker-state.json"
            if state_path.exists():
                try:
                    raw = state_path.read_text(encoding="utf-8")
                    state = _validate_state(loads_strict(raw))
                    for lease_id, lease in state["leases"].items():
                        token = unprotect_secret(
                            lease["ownership_token"],
                            purpose=f"obveri-lease:{lease_id}",
                        )
                        if not isinstance(token, bytes) or len(token) != 32:
                            raise BrokerStateUnavailable(
                                "broker lease ownership token is invalid"
                            )
                except BrokerStateUnavailable:
                    raise
                except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                    raise BrokerStateUnavailable("broker state cannot be read") from exc
                state = copy.deepcopy(state)
                state["broker_epoch"] = epoch
            else:
                state = {
                    "format_version": 1,
                    "broker_epoch": epoch,
                    "requests": {},
                    "leases": {},
                }
            store = cls(directory=directory, lock_file=lock_file, state=state)
            store._write()
            return store
        except Exception:
            _unlock(lock_file)
            lock_file.close()
            raise

    def _write(self) -> None:
        if self._closed:
            raise BrokerStateUnavailable("broker state store is closed")
        _validate_state(self._state)
        data = _canonical_json(self._state)
        temp = self.directory / f".broker-state.{secrets.token_hex(8)}.tmp"
        try:
            with temp.open("xb") as file:
                if os.name != "nt":
                    os.chmod(temp, 0o600)
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp, self.path)
            if os.name != "nt":
                descriptor = os.open(self.directory, os.O_RDONLY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    def snapshot(self) -> dict[str, Any]:
        if self._closed:
            raise BrokerStateUnavailable("broker state store is closed")
        return copy.deepcopy(self._state)

    def request_record(self, request_id: str) -> dict[str, Any] | None:
        if self._closed:
            raise BrokerStateUnavailable("broker state store is closed")
        entry = self._state["requests"].get(request_id)
        return copy.deepcopy(entry) if entry is not None else None

    def begin_request(self, request_id: str, *, fingerprint: str) -> None:
        entry = {"fingerprint": fingerprint, "status": "PENDING", "response": None}
        existing = self._state["requests"].get(request_id)
        if existing is not None:
            if existing != entry:
                raise BrokerStateUnavailable("request journal conflict")
            return
        self._state["requests"][request_id] = entry
        self._write()

    def finish_request(
        self, request_id: str, *, fingerprint: str, response: dict[str, Any]
    ) -> None:
        existing = self._state["requests"].get(request_id)
        pending = {"fingerprint": fingerprint, "status": "PENDING", "response": None}
        completed = {
            "fingerprint": fingerprint,
            "status": "COMPLETED",
            "response": copy.deepcopy(response),
        }
        if existing == completed:
            return
        if existing != pending:
            raise BrokerStateUnavailable("request journal is not pending")
        self._state["requests"][request_id] = completed
        try:
            self._write()
        except BaseException:
            self._state["requests"][request_id] = existing
            raise

    def remember_request(
        self, request_id: str, *, fingerprint: str, response: dict[str, Any]
    ) -> None:
        entry = {
            "fingerprint": fingerprint,
            "status": "COMPLETED",
            "response": copy.deepcopy(response),
        }
        existing = self._state["requests"].get(request_id)
        if existing is not None:
            if existing != entry:
                raise BrokerStateUnavailable("request journal conflict")
            return
        self._state["requests"][request_id] = entry
        try:
            self._write()
        except BaseException:
            self._state["requests"].pop(request_id, None)
            raise

    def put_lease_control(
        self,
        lease_id: str,
        *,
        ownership_token: bytes,
        fence_generation: int,
        containment_id: str,
        pid: int,
    ) -> None:
        if lease_id in self._state["leases"]:
            raise BrokerStateUnavailable("lease control already exists")
        entry = {
            "ownership_token": protect_secret(
                ownership_token, purpose=f"obveri-lease:{lease_id}"
            ),
            "fence_generation": fence_generation,
            "containment_id": containment_id,
            "pid": pid,
            "release_state": "OWNED",
            "receipt_digest": None,
            "receipt_path": None,
        }
        self._state["leases"][lease_id] = entry
        try:
            self._write()
        except BaseException:
            self._state["leases"].pop(lease_id, None)
            raise

    def get_lease_control(self, lease_id: str) -> dict[str, Any]:
        entry = self._state["leases"].get(lease_id)
        if entry is None:
            raise BrokerStateUnavailable("lease control is unavailable")
        result = copy.deepcopy(entry)
        result.setdefault("release_state", "OWNED")
        result.setdefault("receipt_digest", None)
        result.setdefault("receipt_path", None)
        result["ownership_token"] = unprotect_secret(
            result["ownership_token"], purpose=f"obveri-lease:{lease_id}"
        )
        return result

    def list_lease_controls(self) -> dict[str, dict[str, Any]]:
        return {
            lease_id: self.get_lease_control(lease_id)
            for lease_id in tuple(self._state["leases"])
        }

    def mark_release_pending(
        self,
        lease_id: str,
        *,
        receipt_digest: str | None = None,
        receipt_path: str | None = None,
    ) -> None:
        existing = self._state["leases"].get(lease_id)
        if existing is None:
            raise BrokerStateUnavailable("lease control is unavailable")
        if existing.get("release_state", "OWNED") == "LOST":
            raise BrokerStateUnavailable("lost containment authority cannot be released")
        updated = copy.deepcopy(existing)
        updated.update(
            {
                "release_state": "RELEASE_PENDING",
                "receipt_digest": receipt_digest,
                "receipt_path": receipt_path,
            }
        )
        candidate = copy.deepcopy(self._state)
        candidate["leases"][lease_id] = updated
        _validate_state(candidate)
        if existing == updated:
            return
        self._state["leases"][lease_id] = updated
        try:
            self._write()
        except BaseException:
            self._state["leases"][lease_id] = existing
            raise

    def mark_authority_lost(self, lease_id: str) -> None:
        """Persist that the broker no longer owns a live containment handle."""
        existing = self._state["leases"].get(lease_id)
        if existing is None:
            raise BrokerStateUnavailable("lease control is unavailable")
        release_state = existing.get("release_state", "OWNED")
        if release_state == "LOST":
            return
        if release_state != "OWNED":
            raise BrokerStateUnavailable("pending containment release cannot become lost")
        updated = copy.deepcopy(existing)
        updated.update(
            {
                "release_state": "LOST",
                "receipt_digest": None,
                "receipt_path": None,
            }
        )
        candidate = copy.deepcopy(self._state)
        candidate["leases"][lease_id] = updated
        _validate_state(candidate)
        self._state["leases"][lease_id] = updated
        try:
            self._write()
        except BaseException:
            self._state["leases"][lease_id] = existing
            raise

    def remove_lease_control(self, lease_id: str) -> None:
        if lease_id not in self._state["leases"]:
            raise BrokerStateUnavailable("lease control is unavailable")
        entry = self._state["leases"].pop(lease_id)
        try:
            self._write()
        except BaseException:
            self._state["leases"][lease_id] = entry
            raise

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        _unlock(self._lock_file)
        self._lock_file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
