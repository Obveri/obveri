"""Hardened POSIX process-group runtime for macOS and Linux brokers.

Implements the exact same lifecycle contract as `WindowsJobRuntime`:
- `prepare(argv, cwd, env)` spawns the child inside a fresh isolated session and
  process group (`start_new_session=True`, so `pgid == pid`) held at a private
  startup sync pipe BEFORE `os.execve()` executes the target workload.
- `resume(containment_id)` releases the startup gate and verifies `os.execve()`
  completed cleanly via a CLOEXEC error-reporting pipe.
- `observe(containment_id)` returns non-blocking liveness and exit code.
- `active_process_count(containment_id)` counts all live (non-zombie) processes
  remaining in the owned process group via `/proc` on Linux or `/bin/ps` on macOS.
- `terminate(containment_id, timeout)` sends `SIGTERM` then `SIGKILL` to the
  entire process group (`os.killpg`) and waits until active count reaches zero
  and the root PID is no longer observable.
- `release(containment_id)` and `close()` cleanly retire handles and terminate
  any still-owned process groups.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import select
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .observer import LocalProcessObserver
from .windows_runtime import ContainmentNotOwned, RuntimeUnavailable

# Minimal trampoline executed in the newly created session/process-group.
# It reads 1 byte from gate_r_fd; only b"G" proceeds to os.execve().
# Any execve error is written to err_w_fd (which has CLOEXEC set so EOF == exec succeeded).
_GATE_SCRIPT = """import json, os, sys
gr = int(sys.argv[1])
ew = int(sys.argv[2])
os.set_inheritable(ew, False)
raw = os.read(gr, 1)
os.close(gr)
if raw != b"G":
    os._exit(1)
spec = json.loads(sys.argv[3])
try:
    os.execve(spec["exe"], spec["argv"], spec["env"])
except OSError as e:
    os.write(ew, str(e.errno or 1).encode("ascii"))
    os.close(ew)
    os._exit(126)
"""


def parse_linux_stat_pgrp(stat_text: str) -> tuple[int, str, int] | None:
    """Parse `(pid, state, pgrp)` from one `/proc/<pid>/stat` record."""
    rparen = stat_text.rfind(")")
    lparen = stat_text.find("(")
    if lparen < 0 or rparen < 0 or rparen <= lparen:
        return None
    try:
        pid = int(stat_text[:lparen].strip())
    except ValueError:
        return None
    tail = stat_text[rparen + 1 :].strip().split()
    if len(tail) < 3:
        return None
    state = tail[0]
    try:
        pgrp = int(tail[2])
    except ValueError:
        return None
    return pid, state, pgrp


def parse_darwin_ps_pgid_rows(ps_output: str, target_pgid: int) -> list[int]:
    """Return live (non-zombie) PIDs whose PGID matches *target_pgid* from `ps -axo pid=,pgid=,stat=`."""
    live: list[int] = []
    for raw_line in ps_output.splitlines():
        parts = raw_line.split()
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            pgid = int(parts[1])
        except ValueError:
            continue
        proc_stat = parts[2]
        if pgid == target_pgid and "Z" not in proc_stat:
            live.append(pid)
    return live


def count_live_pgid_processes(pgid: int, *, platform_name: str | None = None) -> int:
    """Count non-zombie processes currently belonging to *pgid*."""
    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        proc_root = Path("/proc")
        count = 0
        try:
            entries = list(proc_root.iterdir())
        except OSError as exc:
            raise RuntimeUnavailable("Linux /proc filesystem is unavailable") from exc
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            parsed = parse_linux_stat_pgrp(text)
            if parsed is None:
                continue
            _pid, state, member_pgid = parsed
            if member_pgid == pgid and state != "Z":
                count += 1
        return count

    if plat == "darwin":
        try:
            completed = subprocess.run(
                ["/bin/ps", "-axo", "pid=,pgid=,stat="],
                capture_output=True,
                check=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeUnavailable("macOS process-group observation via /bin/ps failed") from exc
        return len(parse_darwin_ps_pgid_rows(completed.stdout, pgid))

    raise RuntimeUnavailable(f"process-group counting is unsupported on platform {plat}")


def _validate_posix_argv(argv: list[str]) -> tuple[Path, list[str]]:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\x00" not in a for a in argv):
        raise ValueError("argv must be a non-empty list of non-empty strings without NUL bytes")
    exe_path = Path(argv[0])
    if not exe_path.is_absolute():
        raise ValueError("argv[0] must be an absolute executable path")
    try:
        canonical = exe_path.resolve(strict=True)
        st = canonical.stat()
    except OSError as exc:
        raise RuntimeUnavailable(f"executable is unavailable: {exe_path}") from exc
    if not stat.S_ISREG(st.st_mode) or not os.access(canonical, os.X_OK):
        raise RuntimeUnavailable(f"executable is not a regular executable file: {canonical}")
    return canonical, [str(canonical), *argv[1:]]


@dataclass
class _OwnedProcessGroup:
    containment_id: str
    pid: int
    pgid: int
    proc: subprocess.Popen[bytes]
    identity: dict[str, Any]
    gate_write_fd: int | None
    err_read_fd: int | None
    resumed: bool = False
    exit_code: int | None = None


class PosixProcessGroupRuntime:
    """Broker-owned POSIX process-group runtime for macOS and Linux."""

    def __init__(self, *, attached_stdio: bool = False) -> None:
        if sys.platform == "win32":
            raise RuntimeUnavailable("PosixProcessGroupRuntime is not available on Windows")
        self._attached_stdio = bool(attached_stdio)
        self._observer = LocalProcessObserver()
        self._groups: dict[str, _OwnedProcessGroup] = {}
        self._closed = False

    def _close_fd(self, owned: _OwnedProcessGroup, attr: str) -> None:
        fd = getattr(owned, attr)
        if fd is not None:
            setattr(owned, attr, None)
            try:
                os.close(fd)
            except OSError:
                pass

    def prepare(
        self,
        argv: list[str],
        *,
        cwd: str | Path,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if self._closed:
            raise RuntimeUnavailable("POSIX runtime is closed")
        canonical_exe, normalized_argv = _validate_posix_argv(argv)
        cwd_path = Path(cwd).expanduser().resolve(strict=True)
        if not cwd_path.is_dir():
            raise RuntimeUnavailable(f"working directory does not exist: {cwd_path}")

        child_env = dict(env) if env is not None else {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        spec = json.dumps(
            {"exe": str(canonical_exe), "argv": normalized_argv, "env": child_env},
            separators=(",", ":"),
        )

        gate_r, gate_w = os.pipe()
        err_r, err_w = os.pipe()
        # Keep err_w CLOEXEC so successful execve closes it immediately (EOF on err_r).
        os.set_inheritable(gate_r, True)
        os.set_inheritable(err_w, False)
        os.set_inheritable(gate_w, False)
        os.set_inheritable(err_r, False)

        stdio_kwargs: dict[str, Any] = (
            {}
            if self._attached_stdio
            else {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
        )
        proc: subprocess.Popen[bytes] | None = None
        try:
            # Make err_w inheritable ONLY across the Python gate spawn; gate uses CLOEXEC on execve.
            os.set_inheritable(err_w, True)
            proc = subprocess.Popen(
                [sys.executable, "-c", _GATE_SCRIPT, str(gate_r), str(err_w), spec],
                cwd=str(cwd_path),
                env=child_env,
                start_new_session=True,
                pass_fds=(gate_r, err_w),
                close_fds=True,
                **stdio_kwargs,
            )
        except BaseException:
            for fd in (gate_r, gate_w, err_r, err_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        finally:
            for fd in (gate_r, err_w):
                try:
                    os.close(fd)
                except OSError:
                    pass

        assert proc is not None
        pid = int(proc.pid)
        pgid = pid  # start_new_session=True guarantees setsid() -> pgid == pid
        containment_id = f"posix-pgid:{pgid}:{secrets.token_hex(8)}"

        observed = self._observer.observe(pid)
        if observed is None:
            try:
                os.close(gate_w)
            except OSError:
                pass
            try:
                os.close(err_r)
            except OSError:
                pass
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
            raise RuntimeUnavailable("prepared POSIX process disappeared before lease registration")

        identity = {
            **observed,
            "pid": pid,
            "executable_path": str(canonical_exe),
            "containment_id": containment_id,
            "observed_ports": [],
        }
        self._groups[containment_id] = _OwnedProcessGroup(
            containment_id=containment_id,
            pid=pid,
            pgid=pgid,
            proc=proc,
            identity=identity,
            gate_write_fd=gate_w,
            err_read_fd=err_r,
        )
        return dict(identity)

    def resume(self, containment_id: str) -> None:
        owned = self._groups.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        if owned.resumed:
            return
        if owned.gate_write_fd is None or owned.err_read_fd is None:
            raise RuntimeUnavailable("startup gate is unavailable")
        try:
            os.write(owned.gate_write_fd, b"G")
        except OSError as exc:
            raise RuntimeUnavailable(f"failed to release POSIX startup gate: {exc}") from exc
        finally:
            self._close_fd(owned, "gate_write_fd")

        # Wait up to 5s for CLOEXEC EOF (execve succeeded) or errno payload (execve failed).
        err_fd = owned.err_read_fd
        try:
            readable, _, _ = select.select([err_fd], [], [], 5.0)
            if not readable:
                raise RuntimeUnavailable("timed out waiting for POSIX execve confirmation")
            data = os.read(err_fd, 64)
        finally:
            self._close_fd(owned, "err_read_fd")

        if data:
            code_text = data.decode("ascii", errors="replace").strip()
            try:
                err_num = int(code_text)
                detail = os.strerror(err_num)
            except ValueError:
                detail = code_text
            raise RuntimeUnavailable(f"POSIX execve failed: {detail}")
        owned.resumed = True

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
        owned = self._groups.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        polled = owned.proc.poll()
        if polled is None:
            return {**owned.identity, "alive": True, "exit_code": None}
        owned.exit_code = int(polled)
        return {**owned.identity, "alive": False, "exit_code": owned.exit_code}

    def active_process_count(self, containment_id: str) -> int:
        owned = self._groups.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        owned.proc.poll()
        return count_live_pgid_processes(owned.pgid)

    def terminate(self, containment_id: str, *, timeout: float) -> dict[str, Any]:
        owned = self._groups.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or timeout <= 0
        ):
            raise ValueError("timeout must be positive")

        deadline = time.monotonic() + float(timeout)
        # Close startup gate if never resumed so the trampoline exits immediately.
        self._close_fd(owned, "gate_write_fd")
        self._close_fd(owned, "err_read_fd")
        owned.proc.poll()

        def _send_pg(sig: signal.Signals) -> None:
            try:
                os.killpg(owned.pgid, sig)
            except ProcessLookupError:
                pass
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    return
                # On macOS/BSD, signaling a process group whose sole member is an
                # unreaped zombie returns EPERM; reap and verify whether any live
                # process remains before treating EPERM as fatal.
                if exc.errno == errno.EPERM:
                    owned.proc.poll()
                    if count_live_pgid_processes(owned.pgid) == 0:
                        return
                raise RuntimeUnavailable(f"failed to signal process group {owned.pgid}: {exc}") from exc

        _send_pg(signal.SIGTERM)
        grace_deadline = min(deadline, time.monotonic() + min(float(timeout) * 0.4, 1.0))
        while time.monotonic() < grace_deadline:
            owned.proc.poll()
            if count_live_pgid_processes(owned.pgid) == 0 and self._observer.observe(owned.pid) is None:
                if owned.proc.returncode is not None:
                    owned.exit_code = int(owned.proc.returncode)
                return {
                    "containment_id": containment_id,
                    "terminated": True,
                    "active_processes": 0,
                }
            time.sleep(0.02)

        _send_pg(signal.SIGKILL)
        while time.monotonic() < deadline:
            owned.proc.poll()
            if count_live_pgid_processes(owned.pgid) == 0 and self._observer.observe(owned.pid) is None:
                if owned.proc.returncode is not None:
                    owned.exit_code = int(owned.proc.returncode)
                return {
                    "containment_id": containment_id,
                    "terminated": True,
                    "active_processes": 0,
                }
            time.sleep(0.02)
        raise RuntimeUnavailable("contained POSIX process group did not become empty before timeout")

    def release(self, containment_id: str) -> None:
        owned = self._groups.get(containment_id)
        if owned is None:
            raise ContainmentNotOwned("containment is not owned by this broker")
        self._close_fd(owned, "gate_write_fd")
        self._close_fd(owned, "err_read_fd")
        owned.proc.poll()
        del self._groups[containment_id]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        failures: list[str] = []
        for cid in list(self._groups):
            try:
                self.terminate(cid, timeout=2.0)
            except BaseException as exc:  # noqa: BLE001
                failures.append(str(exc))
            finally:
                if cid in self._groups:
                    self.release(cid)
        if failures:
            raise RuntimeUnavailable("; ".join(failures))
