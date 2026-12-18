import errno
import hashlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import obveri.observer as observer_module
from obveri.observer import LocalProcessObserver, ObservationUnavailable
from obveri.reconcile import reconcile_lease
from obveri.registry import Registry

TOKEN = b"0123456789abcdef" * 2
PID = 4242


def stat_tail(state="S", start_ticks="123456"):
    # Modern kernels (3.5+) emit 52 fields. After "(comm) ": state is field 3,
    # fields 4-21 precede starttime (field 22), then fields 23-52.
    return [state] + [str(index) for index in range(4, 22)] + [start_ticks] + ["0"] * 30


def stat_line(state="S", start_ticks="123456", comm="python3", pid_field=None):
    pid_text = str(PID) if pid_field is None else pid_field
    return f"{pid_text} ({comm}) " + " ".join(stat_tail(state, start_ticks)) + "\n"


class FakeProcfs:
    """A temporary /proc stand-in whose stat file can change between reads."""

    def __init__(self, testcase):
        self._directory = tempfile.TemporaryDirectory()
        testcase.addCleanup(self._directory.cleanup)
        self.root = Path(self._directory.name)
        self.process = self.root / str(PID)
        patcher = mock.patch.object(observer_module, "_PROC_ROOT", self.root)
        patcher.start()
        testcase.addCleanup(patcher.stop)

    def write_stat(self, text):
        self.process.mkdir(exist_ok=True)
        (self.process / "stat").write_text(text, encoding="utf-8")

    def remove(self):
        (self.process / "stat").unlink()
        self.process.rmdir()


class ProcfsObservationContractTests(unittest.TestCase):
    """Deterministic procfs contract, independent of interpreter pathlib behavior."""

    def setUp(self):
        self.procfs = FakeProcfs(self)
        self.observer = LocalProcessObserver()

    def readlink(self, *, returns=None, raises=None, then=None):
        def fake(path):
            self.assertEqual(Path(path), self.procfs.process / "exe")
            if then is not None:
                then()
            if raises is not None:
                raise raises
            return returns

        return mock.patch.object(observer_module.os, "readlink", side_effect=fake)

    def test_live_process_reports_exact_kernel_executable_and_start_time(self):
        self.procfs.write_stat(stat_line(state="S", start_ticks="987654"))
        with self.readlink(returns="/usr/bin/python3.11"):
            identity = self.observer._observe_posix(PID)
        self.assertEqual(identity["pid"], PID)
        self.assertEqual(identity["executable_path"], "/usr/bin/python3.11")
        self.assertEqual(identity["process_start_time"], "procfs-clock-ticks:987654")
        self.assertTrue(identity["containment_id"].endswith(f":{PID}:procfs-clock-ticks:987654"))

    def test_comm_with_spaces_and_parentheses_is_parsed_from_last_paren(self):
        self.procfs.write_stat(stat_line(comm="a) (b c", start_ticks="31337"))
        with self.readlink(returns="/usr/bin/odd"):
            identity = self.observer._observe_posix(PID)
        self.assertEqual(identity["process_start_time"], "procfs-clock-ticks:31337")

    def test_absent_process_is_none(self):
        self.procfs.root.mkdir(exist_ok=True)
        with self.readlink(raises=AssertionError("readlink must not run")):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_stat_read_racing_process_exit_is_none(self):
        self.procfs.write_stat(stat_line())
        with mock.patch.object(
            observer_module, "_read_proc_stat_text", side_effect=ProcessLookupError(errno.ESRCH, "gone")
        ):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_zombie_and_dead_states_are_not_live(self):
        for state in ("Z", "X", "x"):
            with self.subTest(state=state):
                self.procfs.write_stat(stat_line(state=state))
                with self.readlink(returns="/proc/4242/exe"):
                    self.assertIsNone(self.observer._observe_posix(PID))

    def test_permission_denied_executable_fails_closed(self):
        self.procfs.write_stat(stat_line())
        with self.readlink(raises=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(ObservationUnavailable):
                self.observer._observe_posix(PID)

    def test_unreadable_stat_fails_closed(self):
        self.procfs.write_stat(stat_line())
        with mock.patch.object(
            observer_module, "_read_proc_stat_text", side_effect=PermissionError(errno.EACCES, "denied")
        ):
            with self.assertRaises(ObservationUnavailable):
                self.observer._observe_posix(PID)

    def test_missing_executable_link_on_live_process_fails_closed(self):
        self.procfs.write_stat(stat_line(state="S"))
        with self.readlink(raises=FileNotFoundError(errno.ENOENT, "no exe")):
            with self.assertRaises(ObservationUnavailable):
                self.observer._observe_posix(PID)

    def test_missing_executable_link_after_exit_is_none(self):
        self.procfs.write_stat(stat_line(state="S"))
        with self.readlink(raises=FileNotFoundError(errno.ENOENT, "gone"), then=self.procfs.remove):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_missing_executable_link_after_becoming_zombie_is_none(self):
        self.procfs.write_stat(stat_line(state="S"))
        with self.readlink(
            raises=FileNotFoundError(errno.ENOENT, "gone"),
            then=lambda: self.procfs.write_stat(stat_line(state="Z")),
        ):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_exit_between_reads_is_none_not_synthesized(self):
        self.procfs.write_stat(stat_line(state="S"))
        with self.readlink(returns="/usr/bin/python3.11", then=self.procfs.remove):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_zombie_between_reads_is_none(self):
        self.procfs.write_stat(stat_line(state="S"))
        with self.readlink(
            returns="/usr/bin/python3.11",
            then=lambda: self.procfs.write_stat(stat_line(state="Z")),
        ):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_pid_reuse_between_reads_fails_closed(self):
        self.procfs.write_stat(stat_line(state="S", start_ticks="1000"))
        with self.readlink(
            returns="/usr/bin/other",
            then=lambda: self.procfs.write_stat(stat_line(state="S", start_ticks="2000")),
        ):
            with self.assertRaises(ObservationUnavailable):
                self.observer._observe_posix(PID)

    def test_unresolved_literal_procfs_exe_path_is_never_accepted(self):
        self.procfs.write_stat(stat_line(state="S"))
        for value in (f"/proc/{PID}/exe", "/proc/self/exe", str(self.procfs.process / "exe")):
            with self.subTest(value=value):
                with self.readlink(returns=value):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_stat_disappearing_before_read_is_none(self):
        self.procfs.write_stat(stat_line())
        with mock.patch.object(
            observer_module, "_read_proc_stat_text", side_effect=FileNotFoundError(errno.ENOENT, "gone")
        ):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_exe_esrch_after_exit_is_none(self):
        self.procfs.write_stat(stat_line(state="S"))
        with self.readlink(raises=ProcessLookupError(errno.ESRCH, "gone"), then=self.procfs.remove):
            self.assertIsNone(self.observer._observe_posix(PID))

    def test_other_exe_oserror_fails_closed(self):
        self.procfs.write_stat(stat_line(state="S"))
        for error in (OSError(errno.EIO, "io"), PermissionError(errno.EPERM, "eperm")):
            with self.subTest(error=error):
                with self.readlink(raises=error):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_non_absolute_executable_text_is_rejected(self):
        self.procfs.write_stat(stat_line())
        for value in ("", "relative/path", "anon_inode:[eventfd]"):
            with self.subTest(value=value):
                with self.readlink(returns=value):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_mismatched_pid_field_fails_closed(self):
        self.procfs.write_stat(stat_line(pid_field="9999"))
        with self.readlink(returns="/usr/bin/python3.11"):
            with self.assertRaises(ObservationUnavailable):
                self.observer._observe_posix(PID)

    def test_non_canonical_or_missing_pid_field_fails_closed(self):
        for pid_field in ("", "abc", "04242", "+4242", "-4242", " 4242", "4242x", "4242.0", "0"):
            with self.subTest(pid_field=pid_field):
                self.procfs.write_stat(stat_line(pid_field=pid_field))
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_stat_without_pid_comm_separator_fails_closed(self):
        tail = " ".join(["S"] + [str(index) for index in range(4, 22)] + ["123", "0", "0"])
        for text in (f"{PID}(python3) {tail}\n", f"(python3) {tail}\n", f"{PID} python3) {tail}\n"):
            with self.subTest(text=text[:20]):
                self.procfs.write_stat(text)
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_missing_or_altered_separator_after_comm_fails_closed(self):
        tail = " ".join(stat_tail(start_ticks="777"))
        for text in (
            f"{PID} (python){tail}\n",
            f"{PID} (python)  {tail}\n",
            f"{PID} (python)\t{tail}\n",
            f"{PID} (python)\n{tail}\n",
            f"{PID} (python)",
            f"{PID} (python) ",
        ):
            with self.subTest(text=repr(text[:22])):
                self.procfs.write_stat(text)
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_altered_separator_before_comm_fails_closed(self):
        tail = " ".join(stat_tail())
        for text in (f"{PID}  (python) {tail}\n", f"{PID}\t(python) {tail}\n", f"{PID} python) {tail}\n"):
            with self.subTest(text=repr(text[:14])):
                self.procfs.write_stat(text)
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_shifted_or_corrupted_fields_fail_closed(self):
        fields = stat_tail(start_ticks="888")
        dropped_before_start = fields[:5] + fields[6:]
        cases = {
            "field dropped before starttime": " ".join(dropped_before_start),
            "truncated after starttime": " ".join(fields[:21]),
            "double space between fields": " ".join(fields[:7]) + "  " + " ".join(fields[7:]),
            "tab between fields": " ".join(fields[:7]) + "\t" + " ".join(fields[7:]),
            "non-integer field": " ".join(fields[:9] + ["abc"] + fields[10:]),
            "signed starttime": " ".join(fields[:19] + ["-888"] + fields[20:]),
            "trailing garbage line": " ".join(fields) + "\nextra",
        }
        for label, tail in cases.items():
            with self.subTest(label):
                self.procfs.write_stat(f"{PID} (python3) {tail}\n")
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_kernel_layout_with_negative_signed_fields_is_accepted(self):
        fields = stat_tail(start_ticks="999")
        fields[5] = "-1"  # tpgid (field 8) is -1 without a controlling terminal
        self.procfs.write_stat(f"{PID} (python3) " + " ".join(fields) + "\n")
        with self.readlink(returns="/usr/bin/python3.11"):
            identity = self.observer._observe_posix(PID)
        self.assertEqual(identity["process_start_time"], "procfs-clock-ticks:999")

    def test_unknown_empty_or_multi_character_state_fails_closed(self):
        for state in ("Q", "", "RS", "s", "z", "?", "1"):
            with self.subTest(state=state):
                self.procfs.write_stat(stat_line(state=state))
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)

    def test_documented_non_terminal_states_remain_observable(self):
        # proc(5): running, sleeping, disk sleep, stopped, tracing stop,
        # paging/waking, wakekill, parked and idle.
        for state in ("R", "S", "D", "T", "t", "W", "K", "P", "I"):
            with self.subTest(state=state):
                self.procfs.write_stat(stat_line(state=state, start_ticks="555"))
                with self.readlink(returns="/usr/bin/python3.11"):
                    identity = self.observer._observe_posix(PID)
                self.assertEqual(identity["pid"], PID)
                self.assertEqual(identity["process_start_time"], "procfs-clock-ticks:555")

    def test_malformed_stat_fails_closed(self):
        for text in ("", "4242 no-parens S 1 2", f"{PID} (x) S 1 2 3", stat_line(start_ticks="12a")):
            with self.subTest(text=text):
                self.procfs.write_stat(text)
                with self.readlink(returns="/usr/bin/python3.11"):
                    with self.assertRaises(ObservationUnavailable):
                        self.observer._observe_posix(PID)


class PsFallbackTests(unittest.TestCase):
    def test_non_procfs_hosts_keep_ps_lstart_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "no-proc"
            completed = subprocess.CompletedProcess([], 0, stdout="Mon Nov  9 10:00:00 2026\n", stderr="")
            with mock.patch.object(observer_module, "_PROC_ROOT", missing), mock.patch.object(
                observer_module, "_trusted_posix_tool", return_value="/bin/ps"
            ), mock.patch.object(observer_module.subprocess, "run", return_value=completed) as run:
                identity = LocalProcessObserver()._observe_posix(PID)
        run.assert_called_once()
        self.assertEqual(identity["process_start_time"], "ps-lstart:Mon Nov  9 10:00:00 2026")
        self.assertIsNone(identity["executable_path"])


@unittest.skipUnless(sys.platform == "win32", "native Windows process contract")
class NativeWindowsProcessTests(unittest.TestCase):
    def test_exited_process_with_open_handle_is_not_live(self):
        process = subprocess.Popen([sys.executable, "-c", "pass"])
        self.addCleanup(lambda: process.poll() is None and process.kill())
        process.wait(timeout=10)

        # Popen deliberately retains its native process handle here. Windows can
        # therefore still open/query the exited process object by PID, but it is
        # no longer a live workload and must not block cleanup proof.
        self.assertIsNone(LocalProcessObserver().observe(process.pid))


@unittest.skipUnless(sys.platform.startswith("linux"), "native Linux procfs contract")
class NativeLinuxProcfsTests(unittest.TestCase):
    def spawn(self, code):
        process = subprocess.Popen([sys.executable, "-c", code])
        self.addCleanup(self._reap, process)
        return process

    @staticmethod
    def _reap(process):
        if process.poll() is None:
            process.kill()
        process.wait(10)

    @staticmethod
    def proc_state(pid):
        try:
            text = (Path("/proc") / str(pid) / "stat").read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        return text[text.rfind(")") + 2]

    def wait_for_state(self, pid, state):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.proc_state(pid) == state:
                return
            time.sleep(0.01)
        self.fail(f"pid {pid} did not reach state {state}")

    def test_current_process_identity_is_stable_with_real_executable(self):
        observer = LocalProcessObserver()
        first = observer.observe(os.getpid())
        second = observer.observe(os.getpid())
        self.assertIsNotNone(first)
        self.assertEqual(first, second)
        self.assertEqual(first["executable_path"], os.path.realpath(sys.executable))
        self.assertFalse(first["executable_path"].startswith("/proc/"))

    def test_live_child_reports_real_executable(self):
        process = self.spawn("import time; time.sleep(30)")
        identity = LocalProcessObserver().observe(process.pid)
        self.assertIsNotNone(identity)
        self.assertEqual(identity["executable_path"], os.path.realpath(sys.executable))
        self.assertTrue(identity["process_start_time"].startswith("procfs-clock-ticks:"))

    def test_exited_and_reaped_child_is_none(self):
        process = self.spawn("pass")
        process.wait(10)
        self.assertIsNone(LocalProcessObserver().observe(process.pid))

    def test_unreaped_zombie_child_is_none(self):
        process = subprocess.Popen([sys.executable, "-c", "pass"])
        try:
            self.wait_for_state(process.pid, "Z")
            self.assertIsNone(LocalProcessObserver().observe(process.pid))
        finally:
            process.wait(10)

    def test_zombie_reconciles_missing_not_match(self):
        live = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        try:
            observer = LocalProcessObserver()
            identity = observer.observe(live.pid)
            with tempfile.TemporaryDirectory() as directory:
                with Registry.open(Path(directory) / "resources.db") as registry:
                    registry.register_lease(_lease(identity), ownership_token=TOKEN)
                    for state in ("PREPARING", "STARTING", "ACTIVE"):
                        registry.transition(
                            "lease-observer", state, reason="test setup", expected_generation=1, ownership_token=TOKEN
                        )
                    live.stdin.close()
                    self.wait_for_state(live.pid, "Z")
                    result = reconcile_lease(
                        registry, "lease-observer", observer, expected_generation=1, ownership_token=TOKEN
                    )
            self.assertEqual(result["classification"], "MISSING")
            self.assertEqual(result["state"], "MISSING")
        finally:
            if live.poll() is None:
                live.kill()
            live.wait(10)

    def test_permission_denied_executable_is_unavailable(self):
        if os.geteuid() == 0:
            self.skipTest("root can read every /proc/<pid>/exe")
        try:
            os.readlink("/proc/1/exe")
        except PermissionError:
            pass
        else:
            self.skipTest("this host permits reading /proc/1/exe")
        with self.assertRaises(ObservationUnavailable):
            LocalProcessObserver().observe(1)


def _lease(identity):
    digest = hashlib.sha256(b"candidate").hexdigest()
    return {
        "schema_version": 1,
        "lease_id": "lease-observer",
        "state": "REQUESTED",
        "project_path": "/work/observer",
        "worktree_path": "/work/observer",
        "owner_actor_id": "agent:test",
        "owner_session_id": "session-observer",
        "candidate_digest": digest,
        "resource_type": "local_process",
        "adapter": "local-observer-v1",
        "assurance_level": "revision_bound",
        "command_digest": digest,
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [],
        "resource_identity": identity,
        "fence_generation": 1,
        "created_at": "2026-11-09T00:00:00Z",
        "updated_at": "2026-11-09T00:00:00Z",
        "expires_at": None,
    }


if __name__ == "__main__":
    unittest.main()
