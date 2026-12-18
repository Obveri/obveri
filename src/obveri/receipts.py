"""Immutable content-addressed evidence receipts."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import secrets
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from typing import Any

from .strict_json import loads_strict


class ReceiptUnavailable(RuntimeError):
    """The receipt store cannot safely persist or verify evidence."""


class ReceiptTampered(ReceiptUnavailable):
    """A content-addressed receipt path does not contain its expected bytes."""


def _canonical(body: dict[str, Any]) -> bytes:
    if not isinstance(body, dict):
        raise ReceiptUnavailable("receipt body must be an object")
    try:
        return (
            json.dumps(
                body,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReceiptUnavailable("receipt body is not canonical JSON") from exc


def _decode_canonical(raw: bytes) -> dict[str, Any]:
    try:
        body = loads_strict(raw)
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ReceiptTampered("content-addressed receipt is invalid") from exc
    if not isinstance(body, dict) or _canonical(body) != raw:
        raise ReceiptTampered("content-addressed receipt is not canonical")
    return body


def _reject_reparse_components(path: Path) -> None:
    current = path
    while True:
        if current.exists():
            attributes = getattr(os.lstat(current), "st_file_attributes", 0)
            if attributes.__and__(1024):
                raise ReceiptUnavailable("receipt path crosses a reparse point")
        if current.parent == current:
            return
        current = current.parent


class ReceiptStore:
    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory).expanduser().absolute()
        _reject_reparse_components(self.directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        _reject_reparse_components(self.directory)
        if not self.directory.is_dir():
            raise ReceiptUnavailable("receipt path is not a directory")

    def write(self, body: dict[str, Any]) -> dict[str, str]:
        raw = _canonical(body)
        digest = hashlib.sha256(raw).hexdigest()
        path = self.directory / f"sha256-{digest}.json"
        if path.exists():
            if path.read_bytes() != raw:
                raise ReceiptTampered("content-addressed receipt was modified")
            return {"receipt_digest": digest, "receipt_path": str(path)}

        temporary = self.directory / f".receipt-{secrets.token_hex(16)}.tmp"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if path.exists():
                if path.read_bytes() != raw:
                    raise ReceiptTampered("content-addressed receipt collision")
                temporary.unlink(missing_ok=True)
            else:
                os.replace(temporary, path)
            if path.read_bytes() != raw:
                raise ReceiptTampered("receipt verification failed after write")
        finally:
            temporary.unlink(missing_ok=True)
        return {"receipt_digest": digest, "receipt_path": str(path)}

    def discard_uncommitted_for_lease(
        self,
        lease_id: str,
        *,
        validator: Callable[[dict[str, Any]], None],
    ) -> int:
        """Remove receipts proven to be broker-prepared but not registry-committed."""
        matches: list[Path] = []
        for path in sorted(self.directory.glob("sha256-*.json")):
            _reject_reparse_components(path)
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if path.name != f"sha256-{digest}.json":
                raise ReceiptTampered("content-addressed receipt name is invalid")
            body = _decode_canonical(raw)
            if body.get("lease_id") == lease_id:
                validator(body)
                matches.append(path)
        for path in matches:
            path.unlink()
            if path.exists():
                raise ReceiptUnavailable("uncommitted receipt could not be discarded")
        return len(matches)

    def find_for_lease(
        self,
        lease_id: str,
        *,
        validator: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, str] | None:
        matches: list[dict[str, str]] = []
        for path in sorted(self.directory.glob("sha256-*.json")):
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if path.name != f"sha256-{digest}.json":
                raise ReceiptTampered("content-addressed receipt name is invalid")
            body = _decode_canonical(raw)
            if body.get("lease_id") == lease_id:
                if validator is not None:
                    validator(body)
                matches.append({"receipt_digest": digest, "receipt_path": str(path)})
        if len(matches) > 1:
            raise ReceiptUnavailable("multiple receipts exist for one lease")
        return matches[0] if matches else None

    @contextmanager
    def locked_reference(
        self,
        lease_id: str,
        reference: dict[str, str],
        *,
        validator: Callable[[dict[str, Any]], None] | None = None,
    ) -> Iterator[dict[str, str]]:
        """Verify and deny write/delete sharing through authority retirement."""
        digest = reference.get("receipt_digest")
        path_text = reference.get("receipt_path")
        if not isinstance(digest, str) or not isinstance(path_text, str):
            raise ReceiptUnavailable("receipt reference is invalid")
        path = Path(path_text).absolute()
        if path.parent != self.directory or path.name != f"sha256-{digest}.json":
            raise ReceiptTampered("receipt reference path is invalid")
        _reject_reparse_components(path)
        if os.name != "nt":
            import fcntl

            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(path, flags)
            except OSError as exc:
                raise ReceiptUnavailable(
                    f"cannot open receipt for locked verification: {exc}"
                ) from exc
            try:
                fcntl.flock(fd, fcntl.LOCK_SH)
                fstat_res = os.fstat(fd)
                lstat_res = path.lstat()
                if (
                    not stat.S_ISREG(fstat_res.st_mode)
                    or fstat_res.st_ino != lstat_res.st_ino
                    or fstat_res.st_dev != lstat_res.st_dev
                ):
                    raise ReceiptTampered("locked receipt identity changed during open")
                if fstat_res.st_size < 0 or fstat_res.st_size > 16 * 1024 * 1024:
                    raise ReceiptUnavailable("locked receipt size is invalid")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 16 * 1024 * 1024:
                        raise ReceiptUnavailable("locked receipt size exceeds limit")
                    chunks.append(chunk)
                raw = b"".join(chunks)
                actual_digest = hashlib.sha256(raw).hexdigest()
                if actual_digest != digest:
                    raise ReceiptTampered("locked receipt digest is invalid")
                body = _decode_canonical(raw)
                if body.get("lease_id") != lease_id:
                    raise ReceiptTampered("locked receipt lease identity is invalid")
                if validator is not None:
                    validator(body)
                yield {"receipt_digest": digest, "receipt_path": str(path)}
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)
            return

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        create_file.restype = wintypes.HANDLE
        read_file = kernel32.ReadFile
        read_file.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        read_file.restype = wintypes.BOOL
        get_size = kernel32.GetFileSizeEx
        get_size.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_longlong)]
        get_size.restype = wintypes.BOOL
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        handle = create_file(
            str(path),
            0x80000000,
            0x00000001,
            None,
            3,
            0x00000080,
            None,
        )
        if handle == ctypes.c_void_p(-1).value:
            raise ReceiptUnavailable(
                "cannot lock receipt for verification: "
                f"Windows error {ctypes.get_last_error()}"
            )
        try:
            size = ctypes.c_longlong()
            if not get_size(handle, ctypes.byref(size)):
                raise ReceiptUnavailable("cannot determine locked receipt size")
            if size.value < 0 or size.value > 16 * 1024 * 1024:
                raise ReceiptUnavailable("locked receipt size is invalid")
            buffer = ctypes.create_string_buffer(size.value)
            read = wintypes.DWORD()
            if size.value and not read_file(
                handle, buffer, size.value, ctypes.byref(read), None
            ):
                raise ReceiptUnavailable("cannot read locked receipt")
            raw = bytes(buffer[: read.value])
            actual_digest = hashlib.sha256(raw).hexdigest()
            if actual_digest != digest:
                raise ReceiptTampered("locked receipt digest is invalid")
            body = _decode_canonical(raw)
            if body.get("lease_id") != lease_id:
                raise ReceiptTampered("locked receipt lease identity is invalid")
            if validator is not None:
                validator(body)
            yield {"receipt_digest": digest, "receipt_path": str(path)}
        finally:
            if not close_handle(handle):
                raise ReceiptUnavailable(
                    "cannot close locked receipt handle: "
                    f"Windows error {ctypes.get_last_error()}"
                )
