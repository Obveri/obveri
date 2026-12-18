"""Native Windows Job Object containment for broker-owned processes."""

from __future__ import annotations

import ctypes
import secrets
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self

from .observer import LocalProcessObserver, ObservationUnavailable


# GetHandleInformation/SetHandleInformation mutate process-wide handle state.
# Keep the complete mutation window serialized through CreateProcessW and the
# restoration, rather than merely protecting construction of STARTUPINFOEX.
_ATTACHED_STDIO_SPAWN_LOCK = threading.Lock()
_ATTACHED_STDIO_CLEANUP_PENDING = threading.Event()
_ATTACHED_STDIO_LOCK_TIMEOUT_SECONDS = 5.0

_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_NO_WINDOW = 0x08000000
_STARTF_USESTDHANDLES = 0x00000100
_HANDLE_FLAG_INHERIT = 0x00000001
_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class RuntimeUnavailable(RuntimeError):
    """The OS runtime cannot prove or perform the requested containment action."""


class ContainmentNotOwned(RuntimeUnavailable):
    """The runtime does not own the requested containment handle."""


if sys.platform == "win32":
    from ctypes import wintypes

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", _STARTUPINFOW),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_longlong),
            ("TotalKernelTime", ctypes.c_longlong),
            ("ThisPeriodTotalUserTime", ctypes.c_longlong),
            ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    class _JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
        _fields_ = [
            ("NumberOfAssignedProcesses", wintypes.DWORD),
            ("NumberOfProcessIdsInList", wintypes.DWORD),
            ("ProcessIdList", ctypes.c_size_t * 1),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]


@dataclass
class _StartupRecovery:
    kernel32: Any
    attached_lock_held: bool
    attribute_list: Any = None
    attribute_list_initialized: bool = False
    attribute_list_deleted: bool = False
    restorations: list[tuple[int, int]] = field(default_factory=list)
    keepalive: tuple[Any, ...] | None = None
    cleanup_failed: bool = False

    def cleanup(self) -> None:
        try:
            if self.attribute_list_initialized and not self.attribute_list_deleted:
                self.kernel32.DeleteProcThreadAttributeList(self.attribute_list)
                self.attribute_list_deleted = True
            remaining: list[tuple[int, int]] = []
            failures: list[int] = []
            for handle, old in self.restorations:
                if not self.kernel32.SetHandleInformation(
                    handle, _HANDLE_FLAG_INHERIT, old & _HANDLE_FLAG_INHERIT
                ):
                    remaining.append((handle, old))
                    failures.append(ctypes.get_last_error())
            self.restorations = remaining
            if failures:
                details = ",".join(str(code) for code in failures)
                raise RuntimeUnavailable(
                    "SetHandleInformation restoration failed "
                    f"(Windows errors {details})"
                )
            self.keepalive = None
            self.cleanup_failed = False
        except BaseException:
            self.cleanup_failed = True
            raise


@dataclass
class _OwnedJob:
    containment_id: str
    pid: int
    process_handle: int | None
    thread_handle: int | None
    job_handle: int | None
    identity: dict[str, Any]
    assigned_to_job: bool = True
    exit_code: int | None = None


class WindowsJobRuntime:
    """Spawn suspended inside a kill-on-close Job Object, then resume."""

    def __init__(self, *, attached_stdio: bool = False) -> None:
        if sys.platform != "win32":
            raise RuntimeUnavailable("Windows Job Objects require Windows")
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_api()
        self._observer = LocalProcessObserver()
        self._jobs: dict[str, _OwnedJob] = {}
        self._startup_recoveries: list[_StartupRecovery] = []
        self._closed = False
        self._attached_stdio = bool(attached_stdio)

    def _configure_api(self) -> None:
        k32 = self._kernel32
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        k32.SetInformationJobObject.restype = wintypes.BOOL
        k32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.QueryInformationJobObject.restype = wintypes.BOOL
        k32.CreateProcessW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(_STARTUPINFOW),
            ctypes.POINTER(_PROCESS_INFORMATION),
        ]
        k32.CreateProcessW.restype = wintypes.BOOL
        k32.ResumeThread.argtypes = [wintypes.HANDLE]
        k32.ResumeThread.restype = wintypes.DWORD
        k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateJobObject.restype = wintypes.BOOL
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.GetStdHandle.argtypes = [wintypes.DWORD]
        k32.GetStdHandle.restype = wintypes.HANDLE
        k32.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetHandleInformation.restype = wintypes.BOOL
        k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
        k32.SetHandleInformation.restype = wintypes.BOOL
        k32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)]
        k32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
        k32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        k32.UpdateProcThreadAttribute.restype = wintypes.BOOL
        k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
        k32.DeleteProcThreadAttributeList.restype = None

    def _startup(self, job: int, recovery: _StartupRecovery):
        """Build creation-time Job containment and optional stdio allowlisting."""
        handles: list[int] = []
        if self._attached_stdio:
            handles = [
                self._kernel32.GetStdHandle(value)
                for value in (0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)
            ]
            invalid = ctypes.c_void_p(-1).value
            if any(handle in (None, 0, invalid) for handle in handles):
                raise RuntimeUnavailable("attached standard handles are unavailable")
        unique_handles = list(dict.fromkeys(handles))
        for handle in unique_handles:
            old = wintypes.DWORD()
            if not self._kernel32.GetHandleInformation(handle, ctypes.byref(old)):
                raise self._error("GetHandleInformation")
            recovery.restorations.append((handle, int(old.value)))
            if not self._kernel32.SetHandleInformation(
                handle, _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT
            ):
                raise self._error("SetHandleInformation")
        attribute_count = 1 + int(bool(unique_handles))
        size = ctypes.c_size_t()
        self._kernel32.InitializeProcThreadAttributeList(
            None, attribute_count, 0, ctypes.byref(size)
        )
        if not size.value:
            raise self._error("InitializeProcThreadAttributeList")
        buffer = ctypes.create_string_buffer(size.value)
        attribute_list = ctypes.cast(buffer, ctypes.c_void_p)
        if not self._kernel32.InitializeProcThreadAttributeList(
            attribute_list, attribute_count, 0, ctypes.byref(size)
        ):
            raise self._error("InitializeProcThreadAttributeList")
        recovery.attribute_list = attribute_list
        recovery.attribute_list_initialized = True
        job_array = (wintypes.HANDLE * 1)(job)
        if not self._kernel32.UpdateProcThreadAttribute(
            attribute_list,
            0,
            _PROC_THREAD_ATTRIBUTE_JOB_LIST,
            ctypes.byref(job_array),
            ctypes.sizeof(job_array),
            None,
            None,
        ):
            raise self._error("UpdateProcThreadAttribute")
        handle_array = None
        if unique_handles:
            handle_array = (wintypes.HANDLE * len(unique_handles))(*unique_handles)
            if not self._kernel32.UpdateProcThreadAttribute(
                attribute_list,
                0,
                _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                ctypes.byref(handle_array),
                ctypes.sizeof(handle_array),
                None,
                None,
            ):
                raise self._error("UpdateProcThreadAttribute")
        recovery.keepalive = (buffer, job_array, handle_array)
        startup = _STARTUPINFOEXW()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        if self._attached_stdio:
            startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            startup.StartupInfo.hStdInput = handles[0]
            startup.StartupInfo.hStdOutput = handles[1]
            startup.StartupInfo.hStdError = handles[2]
        startup.lpAttributeList = attribute_list
        return startup

    def _finish_startup_recovery(self, recovery: _StartupRecovery) -> None:
        try:
            recovery.cleanup()
        except BaseException:
            if recovery.attached_lock_held:
                _ATTACHED_STDIO_CLEANUP_PENDING.set()
            raise
        if recovery.attached_lock_held:
            _ATTACHED_STDIO_CLEANUP_PENDING.clear()
            _ATTACHED_STDIO_SPAWN_LOCK.release()
            recovery.attached_lock_held = False
        if recovery in self._startup_recoveries:
            self._startup_recoveries.remove(recovery)

    def _error(self, operation: str) -> RuntimeUnavailable:
        return RuntimeUnavailable(
            f"{operation} failed (Windows error {ctypes.get_last_error()})"
        )

    def _close_handle(self, handle: int | None) -> None:
        if handle and not self._kernel32.CloseHandle(handle):
            raise self._error("CloseHandle")

    def _close_owned_handle(self, owned: _OwnedJob, attribute: str) -> None:
        handle = getattr(owned, attribute)
        self._close_handle(handle)
        setattr(owned, attribute, None)

    def prepare(
        self,
        argv: list[str],
        *,
        cwd: str | Path,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if self._closed:
            raise RuntimeUnavailable("runtime is closed")
        if any(recovery.cleanup_failed for recovery in self._startup_recoveries):
            raise RuntimeUnavailable(
                "startup cleanup is incomplete; retry runtime close before launching"
            )
        if self._attached_stdio and _ATTACHED_STDIO_CLEANUP_PENDING.is_set():
            raise RuntimeUnavailable(
                "attached startup cleanup is incomplete in another runtime; "
                "retry close on the owning runtime before launching"
            )
        if (
            not isinstance(argv, list)
            or not argv
            or any(
                not isinstance(item, str) or not item or "\x00" in item for item in argv
            )
        ):
            raise ValueError("argv must contain non-empty strings")
        executable = Path(argv[0]).expanduser()
        if not executable.is_absolute() or not executable.is_file():
            raise ValueError("argv[0] must be an existing absolute executable")
        try:
            executable = executable.resolve(strict=True)
        except OSError as exc:
            raise ValueError("argv[0] executable cannot be resolved") from exc
        canonical_argv = [str(executable), *argv[1:]]
        cwd_path = Path(cwd).expanduser().resolve()
        if not cwd_path.is_dir():
            raise ValueError("cwd must be an existing directory")
        if env is not None and (
            not isinstance(env, dict)
            or any(
                not isinstance(key, str)
                or not key
                or "=" in key
                or "\x00" in key
                or not isinstance(value, str)
                or "\x00" in value
                for key, value in env.items()
            )
        ):
            raise ValueError("env must contain valid string pairs")

        job = self._kernel32.CreateJobObjectW(None, None)
        if not job:
            raise self._error("CreateJobObjectW")
        process = None
        thread = None
        pid = 0
        assigned_to_job = False
        try:
            limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not self._kernel32.SetInformationJobObject(
                job,
                _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(limits),
                ctypes.sizeof(limits),
            ):
                raise self._error("SetInformationJobObject")

            startup_recovery = _StartupRecovery(
                kernel32=self._kernel32,
                attached_lock_held=False,
            )
            if self._attached_stdio:
                if not _ATTACHED_STDIO_SPAWN_LOCK.acquire(
                    timeout=_ATTACHED_STDIO_LOCK_TIMEOUT_SECONDS
                ):
                    raise RuntimeUnavailable(
                        "timed out waiting for the attached startup lock; "
                        "another runtime may have incomplete cleanup"
                    )
                startup_recovery.attached_lock_held = True
                if _ATTACHED_STDIO_CLEANUP_PENDING.is_set():
                    _ATTACHED_STDIO_SPAWN_LOCK.release()
                    startup_recovery.attached_lock_held = False
                    raise RuntimeUnavailable(
                        "attached startup cleanup is incomplete in another runtime; "
                        "retry close on the owning runtime before launching"
                    )
            try:
                self._startup_recoveries.append(startup_recovery)
            except BaseException:
                if startup_recovery.attached_lock_held:
                    _ATTACHED_STDIO_SPAWN_LOCK.release()
                    startup_recovery.attached_lock_held = False
                raise
            try:
                startup_ex = self._startup(job, startup_recovery)
                startup_pointer = ctypes.cast(
                    ctypes.byref(startup_ex), ctypes.POINTER(_STARTUPINFOW)
                )
                inherit_handles = self._attached_stdio
                flags = (
                    _CREATE_SUSPENDED
                    | _CREATE_UNICODE_ENVIRONMENT
                    | _EXTENDED_STARTUPINFO_PRESENT
                )
                if not self._attached_stdio:
                    flags |= _CREATE_NO_WINDOW
                info = _PROCESS_INFORMATION()
                command_line = ctypes.create_unicode_buffer(
                    subprocess.list2cmdline(canonical_argv)
                )
                environment = None
                environment_buffer = None
                if env is not None:
                    environment_text = (
                        "\x00".join(
                            f"{key}={value}"
                            for key, value in sorted(
                                env.items(), key=lambda item: item[0].upper()
                            )
                        )
                        + "\x00\x00"
                    )
                    environment_buffer = ctypes.create_unicode_buffer(environment_text)
                    environment = ctypes.cast(environment_buffer, ctypes.c_void_p)
                try:
                    created = self._kernel32.CreateProcessW(
                        str(executable),
                        command_line,
                        None,
                        None,
                        inherit_handles,
                        flags,
                        environment,
                        str(cwd_path),
                        startup_pointer,
                        ctypes.byref(info),
                    )
                except BaseException:
                    if info.hProcess:
                        process = info.hProcess
                        thread = info.hThread
                        pid = int(info.dwProcessId)
                        assigned_to_job = True
                    raise
                if created:
                    process = info.hProcess
                    thread = info.hThread
                    pid = int(info.dwProcessId)
                    assigned_to_job = True
            finally:
                self._finish_startup_recovery(startup_recovery)
            if not created:
                raise self._error("CreateProcessW")

            try:
                identity = self._observer.observe(int(info.dwProcessId))
            except ObservationUnavailable as exc:
                raise RuntimeUnavailable(
                    "spawned process identity is unavailable"
                ) from exc
            if identity is None:
                raise RuntimeUnavailable(
                    "spawned process exited before identity verification"
                )
            containment_id = "windows-job:" + secrets.token_hex(16)
            identity = dict(identity)
            identity["containment_id"] = containment_id
            owned = _OwnedJob(
                containment_id=containment_id,
                pid=int(info.dwProcessId),
                process_handle=process,
                thread_handle=thread,
                job_handle=job,
                identity=identity,
            )
            self._jobs[containment_id] = owned
            thread = None
            return dict(identity)
        except BaseException as original:
            cleanup_failures: list[str] = []
            process_terminated = process is None
            if process:
                if not self._kernel32.TerminateProcess(process, 1):
                    cleanup_failures.append(str(self._error("TerminateProcess")))
                else:
                    wait = self._kernel32.WaitForSingleObject(process, 5000)
                    if wait == 258:
                        cleanup_failures.append(
                            "prepared process did not terminate before timeout"
                        )
                    elif wait != 0:
                        cleanup_failures.append(str(self._error("WaitForSingleObject")))
                    else:
                        process_terminated = True
            remaining = {
                "thread_handle": thread,
                "process_handle": process,
                "job_handle": job,
            }
            for name in ("thread_handle", "process_handle", "job_handle"):
                if name == "process_handle" and not process_terminated:
                    continue
                try:
                    self._close_handle(remaining[name])
                    remaining[name] = None
                except RuntimeUnavailable as exc:
                    cleanup_failures.append(str(exc))
            if cleanup_failures:
                if any(remaining.values()):
                    containment_id = "windows-job:recovery:" + secrets.token_hex(16)
                    self._jobs[containment_id] = _OwnedJob(
                        containment_id=containment_id,
                        pid=pid,
                        process_handle=remaining["process_handle"],
                        thread_handle=remaining["thread_handle"],
                        job_handle=remaining["job_handle"],
                        identity={"pid": pid, "containment_id": containment_id},
                        assigned_to_job=assigned_to_job,
                    )
                raise RuntimeUnavailable(
                    "prepare failed and native cleanup was incomplete: "
                    + "; ".join(cleanup_failures)
                ) from original
            raise

    def resume(self, containment_id: str) -> None:
        owned = self._jobs.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        if owned.thread_handle is None:
            return
        if self._kernel32.ResumeThread(owned.thread_handle) == 0xFFFFFFFF:
            raise self._error("ResumeThread")
        self._close_owned_handle(owned, "thread_handle")

    def spawn(
        self,
        argv: list[str],
        *,
        cwd: str | Path,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        identity = self.prepare(argv, cwd=cwd, env=env)
        self.resume(identity["containment_id"])
        return identity

    def observe(self, containment_id: str) -> dict[str, Any]:
        owned = self._jobs.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        if owned.process_handle is None:
            return {
                **owned.identity,
                "alive": False,
                "exit_code": owned.exit_code,
            }
        wait = self._kernel32.WaitForSingleObject(owned.process_handle, 0)
        if wait == 258:
            return {
                **owned.identity,
                "alive": True,
                "exit_code": None,
            }
        if wait != 0:
            raise self._error("WaitForSingleObject")
        exit_code = wintypes.DWORD()
        if not self._kernel32.GetExitCodeProcess(
            owned.process_handle, ctypes.byref(exit_code)
        ):
            raise self._error("GetExitCodeProcess")
        owned.exit_code = int(exit_code.value)
        self._close_owned_handle(owned, "thread_handle")
        self._close_owned_handle(owned, "process_handle")
        return {
            **owned.identity,
            "alive": False,
            "exit_code": owned.exit_code,
        }

    def _job_process_ids(self, owned: _OwnedJob) -> list[int]:
        if owned.job_handle is None:
            raise ContainmentNotOwned("Job handle is not owned by this broker")
        capacity = 64
        while capacity <= 65536:
            size = 8 + capacity * ctypes.sizeof(ctypes.c_size_t)
            buffer = ctypes.create_string_buffer(size)
            returned = wintypes.DWORD()
            if self._kernel32.QueryInformationJobObject(
                owned.job_handle,
                3,
                buffer,
                size,
                ctypes.byref(returned),
            ):
                header = ctypes.cast(
                    buffer, ctypes.POINTER(_JOBOBJECT_BASIC_PROCESS_ID_LIST)
                ).contents
                listed = int(header.NumberOfProcessIdsInList)
                assigned = int(header.NumberOfAssignedProcesses)
                if assigned > listed or listed > capacity:
                    capacity *= 2
                    continue
                offset = _JOBOBJECT_BASIC_PROCESS_ID_LIST.ProcessIdList.offset
                values = (ctypes.c_size_t * listed).from_buffer(buffer, offset)
                return [int(pid) for pid in values]
            if ctypes.get_last_error() != 234:
                raise self._error("QueryInformationJobObject")
            capacity *= 2
        raise RuntimeUnavailable("Job process list exceeds supported capacity")

    def active_process_count(self, containment_id: str) -> int:
        owned = self._jobs.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        accounting = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        returned = wintypes.DWORD()
        if not self._kernel32.QueryInformationJobObject(
            owned.job_handle,
            1,
            ctypes.byref(accounting),
            ctypes.sizeof(accounting),
            ctypes.byref(returned),
        ):
            raise self._error("QueryInformationJobObject")
        return int(accounting.ActiveProcesses)

    def terminate(self, containment_id: str, *, timeout: float) -> dict[str, Any]:
        owned = self._jobs.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or timeout <= 0
        ):
            raise ValueError("timeout must be positive")
        deadline = time.monotonic() + float(timeout)
        if owned.job_handle is not None and owned.assigned_to_job:
            if not self._kernel32.TerminateJobObject(owned.job_handle, 1):
                raise self._error("TerminateJobObject")
        elif not owned.assigned_to_job and owned.process_handle is not None:
            current_wait = self._kernel32.WaitForSingleObject(owned.process_handle, 0)
            if current_wait == 258:
                if not self._kernel32.TerminateProcess(owned.process_handle, 1):
                    raise self._error("TerminateProcess")
            elif current_wait != 0:
                raise self._error("WaitForSingleObject")
        if owned.process_handle is not None:
            wait = self._kernel32.WaitForSingleObject(
                owned.process_handle, min(round(timeout * 1000), 0xFFFFFFFE)
            )
            if wait == 258:
                raise RuntimeUnavailable(
                    "contained process did not terminate before timeout"
                )
            if wait != 0:
                raise self._error("WaitForSingleObject")
            exit_code = wintypes.DWORD()
            if not self._kernel32.GetExitCodeProcess(
                owned.process_handle, ctypes.byref(exit_code)
            ):
                raise self._error("GetExitCodeProcess")
            owned.exit_code = int(exit_code.value)
            self._close_owned_handle(owned, "thread_handle")
            self._close_owned_handle(owned, "process_handle")
        while time.monotonic() < deadline:
            active_processes = (
                self.active_process_count(containment_id)
                if owned.job_handle is not None
                else 0
            )
            if active_processes == 0 and (
                owned.pid <= 0 or self._observer.observe(owned.pid) is None
            ):
                return {
                    "containment_id": containment_id,
                    "terminated": True,
                    "active_processes": 0,
                }
            time.sleep(0.01)
        raise RuntimeUnavailable("contained Job did not become empty before timeout")

    def release(self, containment_id: str) -> None:
        owned = self._jobs.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        self._close_owned_handle(owned, "thread_handle")
        self._close_owned_handle(owned, "process_handle")
        self._close_owned_handle(owned, "job_handle")
        del self._jobs[containment_id]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            failures: list[str] = []
            for recovery in list(self._startup_recoveries):
                try:
                    self._finish_startup_recovery(recovery)
                except RuntimeUnavailable as exc:
                    failures.append(f"startup cleanup: {exc}")
            for containment_id, owned in list(self._jobs.items()):
                try:
                    member_pids = (
                        self._job_process_ids(owned)
                        if owned.job_handle is not None
                        else ([owned.pid] if owned.pid > 0 else [])
                    )
                    self.terminate(containment_id, timeout=5.0)
                except RuntimeUnavailable as exc:
                    failures.append(f"pid {owned.pid}: {exc}")
                    continue
                deadline = time.monotonic() + 5.0
                remaining = set(member_pids)
                while remaining and time.monotonic() < deadline:
                    remaining = {
                        pid
                        for pid in remaining
                        if self._observer.observe(pid) is not None
                    }
                    if remaining:
                        time.sleep(0.01)
                if remaining:
                    failures.append(
                        "Job descendants remained observable: "
                        + ",".join(str(pid) for pid in sorted(remaining))
                    )
                    continue
                try:
                    self.release(containment_id)
                except RuntimeUnavailable as exc:
                    failures.append(f"pid {owned.pid}: {exc}")
            if failures:
                raise RuntimeUnavailable("; ".join(failures))
        except BaseException:
            self._closed = False
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
