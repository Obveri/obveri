"""Read-only local process observation with no stop/kill capability."""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import re
import socket
import subprocess
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class ObservationUnavailable(RuntimeError):
    """The OS cannot provide enough evidence to classify the process."""


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _trusted_posix_tool(name: str) -> str:
    for directory in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        candidate = Path(directory) / name
        if candidate.is_file():
            return str(candidate)
    raise ObservationUnavailable(f"trusted {name} executable is unavailable")


def _host_id() -> str:
    basis = f"{platform.system()}|{platform.node()}|{socket.gethostname()}"
    return "host-sha256:" + _digest(basis)


def _windows_boot_id() -> str:
    class GUID(ctypes.Structure):
        _fields_ = [
            ("data1", ctypes.c_ulong),
            ("data2", ctypes.c_ushort),
            ("data3", ctypes.c_ushort),
            ("data4", ctypes.c_ubyte * 8),
        ]

    class BootEnvironment(ctypes.Structure):
        _fields_ = [
            ("boot_identifier", GUID),
            ("firmware_type", ctypes.c_ulong),
            ("boot_flags", ctypes.c_ulonglong),
        ]

    information = BootEnvironment()
    status = ctypes.WinDLL("ntdll").NtQuerySystemInformation(
        90,
        ctypes.byref(information),
        ctypes.sizeof(information),
        None,
    )
    if status == 0:
        identifier = uuid.UUID(bytes_le=bytes(information.boot_identifier))
        return f"windows-boot:{identifier}"

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetTickCount64.restype = ctypes.c_ulonglong
    boot_epoch = round((time.time() - kernel32.GetTickCount64() / 1000) / 60) * 60
    return "windows-boot-sha256:" + _digest(str(boot_epoch))


def _posix_boot_id() -> str:
    path = Path("/proc/sys/kernel/random/boot_id")
    if path.is_file():
        return "linux-boot:" + path.read_text(encoding="utf-8").strip()
    try:
        value = subprocess.run(
            [_trusted_posix_tool("sysctl"), "-n", "kern.boottime"],
            check=True,
            capture_output=True,
            text=True,
            timeout=2,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        value = f"unknown-boot:{platform.node()}"
    return "posix-boot-sha256:" + _digest(value)


_HOST_ID = _host_id()
_BOOT_ID = _windows_boot_id() if os.name == "nt" else _posix_boot_id()
_PROC_ROOT = Path("/proc")
_NOT_LIVE_STATES = frozenset({"Z", "X", "x"})
# proc(5) state codes, including historical ones still emitted by some kernels.
_LIVE_STATES = frozenset({"R", "S", "D", "T", "t", "W", "K", "P", "I"})
_MIN_STAT_FIELDS_AFTER_COMM = 50  # fields 3..52
_STAT_INTEGER = re.compile(r"-?[0-9]+")


def _read_proc_stat_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _read_proc_stat(proc: Path, pid: int) -> tuple[str, str] | None:
    """Return (state, starttime) from /proc/<pid>/stat, or None when the pid is gone."""
    try:
        text = _read_proc_stat_text(proc / "stat")
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, UnicodeError) as exc:
        raise ObservationUnavailable(f"cannot observe pid {pid}") from exc
    # Format: "<pid> (<comm>) <state> <field 4> ... <field 52>\n", single-space
    # separated. comm may contain spaces and parentheses, so it ends at the
    # last ")". Field counts below 52 predate Linux 3.5 and are rejected.
    pid_field, separator, _ = text.partition(" (")
    close = text.rfind(")")
    if (
        not separator
        or pid_field != str(pid)
        or close < len(pid_field) + 2
        or text[close + 1 : close + 2] != " "
        or not text.endswith("\n")
    ):
        raise ObservationUnavailable(f"malformed procfs stat for pid {pid}")
    fields = text[close + 2 : -1].split(" ")
    if (
        len(fields) < _MIN_STAT_FIELDS_AFTER_COMM
        or not all(_STAT_INTEGER.fullmatch(field) for field in fields[1:])
        or fields[19].startswith("-")  # starttime is unsigned
    ):
        raise ObservationUnavailable(f"malformed procfs stat for pid {pid}")
    state = fields[0]
    if state not in _LIVE_STATES and state not in _NOT_LIVE_STATES:
        raise ObservationUnavailable(f"unknown procfs state for pid {pid}")
    return state, fields[19]


def _not_live(sample: tuple[str, str] | None) -> bool:
    return sample is None or sample[0] in _NOT_LIVE_STATES


class LocalProcessObserver:
    """Collect exact-enough local identity without taking control of the process."""

    def observe(self, pid: int) -> dict[str, Any] | None:
        if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
            raise ValueError("pid must be a positive integer")
        if os.name == "nt":
            return self._observe_windows(pid)
        return self._observe_posix(pid)

    def _observe_windows(self, pid: int) -> dict[str, Any] | None:
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        process_query_limited_information = 0x1000
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            error = ctypes.get_last_error()
            if error in {87, 1168}:  # invalid parameter / not found
                return None
            raise ObservationUnavailable(
                f"cannot observe pid {pid}: Windows error {error}"
            )
        try:
            creation = wintypes.FILETIME()
            exit_time = wintypes.FILETIME()
            kernel = wintypes.FILETIME()
            user = wintypes.FILETIME()
            if not kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel),
                ctypes.byref(user),
            ):
                raise ObservationUnavailable(
                    f"cannot read creation time for pid {pid}: Windows error {ctypes.get_last_error()}"
                )
            exit_ticks = (exit_time.dwHighDateTime << 32) | exit_time.dwLowDateTime
            if exit_ticks != 0:
                return None
            ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
            unix_seconds = (ticks - 116444736000000000) / 10_000_000
            start = (
                datetime.fromtimestamp(unix_seconds, UTC)
                .isoformat()
                .replace("+00:00", "Z")
            )

            size = wintypes.DWORD(32768)
            buffer = ctypes.create_unicode_buffer(size.value)
            executable = None
            if kernel32.QueryFullProcessImageNameW(
                handle, 0, buffer, ctypes.byref(size)
            ):
                executable = buffer.value
            containment = f"observe-only:{_HOST_ID}:{_BOOT_ID}:{pid}:{start}"
            return {
                "host_id": _HOST_ID,
                "boot_id": _BOOT_ID,
                "pid": pid,
                "process_start_time": start,
                "executable_path": executable,
                "containment_id": containment,
                "observed_ports": [],
            }
        finally:
            if not kernel32.CloseHandle(handle):
                raise ObservationUnavailable(
                    f"cannot close process handle for pid {pid}: "
                    f"Windows error {ctypes.get_last_error()}"
                )

    def _observe_posix(self, pid: int) -> dict[str, Any] | None:
        proc = _PROC_ROOT / str(pid)
        if proc.parent.exists():
            before = _read_proc_stat(proc, pid)
            if _not_live(before):
                return None
            try:
                executable = os.readlink(proc / "exe")
            except (FileNotFoundError, ProcessLookupError) as exc:
                # Absence is conclusive only if the process has gone or is not live.
                if _not_live(_read_proc_stat(proc, pid)):
                    return None
                raise ObservationUnavailable(
                    f"executable evidence unavailable for live pid {pid}"
                ) from exc
            except OSError as exc:
                raise ObservationUnavailable(f"cannot observe pid {pid}") from exc
            after = _read_proc_stat(proc, pid)
            if _not_live(after):
                return None
            if after[1] != before[1]:
                raise ObservationUnavailable(
                    f"pid {pid} identity changed during observation"
                )
            if not executable.startswith("/") or executable.startswith(
                (f"{_PROC_ROOT}/", "/proc/")
            ):
                raise ObservationUnavailable(
                    f"untrusted executable evidence for pid {pid}"
                )
            start = f"procfs-clock-ticks:{before[1]}"
        else:
            try:
                completed = subprocess.run(
                    [_trusted_posix_tool("ps"), "-o", "lstart=", "-p", str(pid)],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise ObservationUnavailable(f"cannot observe pid {pid}") from exc
            process_start = completed.stdout.strip()
            if completed.returncode == 1 and not process_start:
                return None
            if completed.returncode != 0 or not process_start:
                raise ObservationUnavailable(f"cannot read start time for pid {pid}")
            start = f"ps-lstart:{process_start}"
            executable = None
        containment = f"observe-only:{_HOST_ID}:{_BOOT_ID}:{pid}:{start}"
        return {
            "host_id": _HOST_ID,
            "boot_id": _BOOT_ID,
            "pid": pid,
            "process_start_time": start,
            "executable_path": executable,
            "containment_id": containment,
            "observed_ports": [],
        }
