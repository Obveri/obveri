from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import obveri.windows_runtime as windows_runtime
from obveri.observer import LocalProcessObserver, ObservationUnavailable
from obveri.windows_runtime import (
    ContainmentNotOwned,
    RuntimeUnavailable,
    WindowsJobRuntime,
)


@unittest.skipUnless(sys.platform == "win32", "Windows Job Object contract")
class WindowsRuntimeTests(unittest.TestCase):
    def test_attached_stdio_launch_accepts_merged_stdout_and_stderr(self):
        import ctypes
        from ctypes import wintypes

        runtime = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(runtime.close)
        kernel32 = runtime._kernel32
        kernel32.SetStdHandle.argtypes = [wintypes.DWORD, wintypes.HANDLE]
        kernel32.SetStdHandle.restype = wintypes.BOOL
        std_output = kernel32.GetStdHandle(0xFFFFFFF5)
        original_error = kernel32.GetStdHandle(0xFFFFFFF4)
        invalid = ctypes.c_void_p(-1).value
        self.assertNotIn(std_output, (None, 0, invalid))
        self.assertNotIn(original_error, (None, 0, invalid))

        def handle_flags(handle):
            flags = wintypes.DWORD()
            self.assertTrue(kernel32.GetHandleInformation(handle, ctypes.byref(flags)))
            return int(flags.value)

        original_output_flags = handle_flags(std_output)
        self.assertTrue(kernel32.SetStdHandle(0xFFFFFFF4, std_output))
        try:
            self.assertEqual(kernel32.GetStdHandle(0xFFFFFFF4), std_output)
            prepared = runtime.prepare(
                [sys.executable, "-c", "pass"], cwd=self.directory
            )
            self.assertEqual(handle_flags(std_output), original_output_flags)
            runtime.resume(prepared["containment_id"])
        finally:
            try:
                self.assertTrue(kernel32.SetStdHandle(0xFFFFFFF4, original_error))
            finally:
                self.assertTrue(
                    kernel32.SetHandleInformation(
                        std_output, 1, original_output_flags & 1
                    )
                )

    def test_attached_stdio_spawn_window_is_process_serialized_and_restores_flags(self):
        first = WindowsJobRuntime(attached_stdio=True)
        second = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        handles = [first._kernel32.GetStdHandle(value) for value in (0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)]

        def flags():
            import ctypes
            from ctypes import wintypes
            values = []
            for handle in handles:
                current = wintypes.DWORD()
                self.assertTrue(first._kernel32.GetHandleInformation(handle, ctypes.byref(current)))
                values.append(int(current.value))
            return values

        before = flags()
        entered_first = threading.Event()
        entered_second = threading.Event()
        release_first = threading.Event()
        critical = 0
        maximum = 0
        guard = threading.Lock()
        identities = []
        errors = []

        def wrap(runtime, entered, block=False):
            native = runtime._kernel32.CreateProcessW
            def create(*args):
                nonlocal critical, maximum
                with guard:
                    critical += 1
                    maximum = max(maximum, critical)
                entered.set()
                try:
                    if block and not release_first.wait(5):
                        raise AssertionError("barrier timeout")
                    return native(*args)
                finally:
                    with guard:
                        critical -= 1
            return create

        def prepare(runtime):
            try:
                identities.append(runtime.prepare([sys.executable, "-c", "pass"], cwd=self.directory))
            except BaseException as exc:
                errors.append(exc)

        with mock.patch.object(first._kernel32, "CreateProcessW", side_effect=wrap(first, entered_first, True)), \
             mock.patch.object(second._kernel32, "CreateProcessW", side_effect=wrap(second, entered_second)):
            thread_one = threading.Thread(target=prepare, args=(first,))
            thread_two = threading.Thread(target=prepare, args=(second,))
            thread_one.start()
            self.assertTrue(entered_first.wait(2))
            thread_two.start()
            self.assertFalse(entered_second.wait(0.2), "second CreateProcess entered serialized region")
            release_first.set()
            thread_one.join(5)
            thread_two.join(5)

        self.assertFalse(thread_one.is_alive())
        self.assertFalse(thread_two.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(identities), 2)
        self.assertEqual(maximum, 1)
        self.assertEqual(flags(), before)
        first.close()
        second.close()
        self.assertEqual(first._jobs, {})
        self.assertEqual(second._jobs, {})

        failed = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(failed.close)
        with mock.patch.object(failed, "_startup", side_effect=RuntimeError("injected")), \
             self.assertRaisesRegex(RuntimeError, "injected"):
            failed.prepare([sys.executable, "-c", "pass"], cwd=self.directory)
        failed.close()
        # A failure in the attached startup region must release the global lock.
        acquired = windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.acquire(timeout=1.0)
        self.assertTrue(acquired, "attached startup lock was not released")
        if acquired:
            windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.release()
        third = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(third.close)
        prepared = third.prepare([sys.executable, "-c", "pass"], cwd=self.directory)
        self.assertIn(prepared["containment_id"], third._jobs)
        third.close()

    def test_prepare_cleanup_close_failure_retains_handles_for_runtime_retry(self):
        runtime = WindowsJobRuntime()
        with (
            mock.patch.object(
                runtime._observer,
                "observe",
                side_effect=ObservationUnavailable("identity-injected"),
            ),
            mock.patch.object(runtime._kernel32, "CloseHandle", return_value=0),
            self.assertRaisesRegex(RuntimeUnavailable, "native cleanup was incomplete"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        self.assertEqual(len(runtime._jobs), 1)
        runtime.close()
        self.assertEqual(runtime._jobs, {})

    def test_prepare_uses_creation_time_job_list_without_postcreation_assignment(self):
        job_list = 0x0002000D
        handle_list = 0x00020002
        for attached_stdio in (False, True):
            with self.subTest(attached_stdio=attached_stdio):
                runtime = WindowsJobRuntime(attached_stdio=attached_stdio)
                self.addCleanup(runtime.close)
                native_update = runtime._kernel32.UpdateProcThreadAttribute
                native_create = runtime._kernel32.CreateProcessW
                attributes = []
                create_calls = []

                def capture(*args):
                    attributes.append(int(args[2]))
                    return native_update(*args)

                def capture_create(*args):
                    create_calls.append(args)
                    return native_create(*args)

                with (
                    mock.patch.object(
                        runtime._kernel32,
                        "UpdateProcThreadAttribute",
                        side_effect=capture,
                    ),
                    mock.patch.object(
                        runtime._kernel32,
                        "AssignProcessToJobObject",
                        side_effect=AssertionError("post-creation assignment called"),
                    ),
                    mock.patch.object(
                        runtime._kernel32,
                        "CreateProcessW",
                        side_effect=capture_create,
                    ),
                ):
                    prepared = runtime.prepare(
                        [sys.executable, "-c", "pass"], cwd=str(ROOT)
                    )

                expected = [job_list, handle_list] if attached_stdio else [job_list]
                self.assertCountEqual(attributes, expected)
                self.assertEqual(len(create_calls), 1)
                self.assertEqual(bool(create_calls[0][4]), attached_stdio)
                self.assertTrue(int(create_calls[0][5]) & 0x00080000)
                self.assertEqual(
                    bool(int(create_calls[0][5]) & 0x08000000),
                    not attached_stdio,
                )
                self.assertEqual(
                    runtime.active_process_count(prepared["containment_id"]), 1
                )

    def test_job_attribute_update_failure_creates_no_process(self):
        import ctypes

        runtime = WindowsJobRuntime()
        self.addCleanup(runtime.close)
        native_update = runtime._kernel32.UpdateProcThreadAttribute

        def fail_job_update(*args):
            if int(args[2]) == 0x0002000D:
                ctypes.set_last_error(87)
                return 0
            return native_update(*args)

        with (
            mock.patch.object(
                runtime._kernel32,
                "UpdateProcThreadAttribute",
                side_effect=fail_job_update,
            ),
            mock.patch.object(
                runtime._kernel32,
                "CreateProcessW",
                side_effect=AssertionError("process creation must not be reached"),
            ) as create_process,
            self.assertRaisesRegex(RuntimeUnavailable, "UpdateProcThreadAttribute"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        create_process.assert_not_called()
        self.assertEqual(runtime._jobs, {})

    def test_failed_attribute_list_initialization_is_not_deleted(self):
        import ctypes

        runtime = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(runtime.close)
        native_initialize = runtime._kernel32.InitializeProcThreadAttributeList

        def fail_second_initialize(attribute_list, *args):
            if attribute_list:
                ctypes.set_last_error(87)
                return 0
            return native_initialize(attribute_list, *args)

        with (
            mock.patch.object(
                runtime._kernel32,
                "InitializeProcThreadAttributeList",
                side_effect=fail_second_initialize,
            ),
            mock.patch.object(
                runtime._kernel32, "DeleteProcThreadAttributeList"
            ) as delete_attributes,
            self.assertRaisesRegex(RuntimeUnavailable, "InitializeProcThreadAttributeList"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        delete_attributes.assert_not_called()
        self.assertEqual(runtime._jobs, {})

    def test_attached_handle_attribute_failure_restores_handles_and_lock(self):
        import ctypes
        from ctypes import wintypes

        runtime = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(runtime.close)
        handles = [
            runtime._kernel32.GetStdHandle(value)
            for value in (0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)
        ]

        def flags():
            values = []
            for handle in handles:
                current = wintypes.DWORD()
                self.assertTrue(
                    runtime._kernel32.GetHandleInformation(
                        handle, ctypes.byref(current)
                    )
                )
                values.append(int(current.value))
            return values

        before = flags()
        native_update = runtime._kernel32.UpdateProcThreadAttribute

        def fail_handle_update(*args):
            if int(args[2]) == 0x00020002:
                ctypes.set_last_error(87)
                return 0
            return native_update(*args)

        with (
            mock.patch.object(
                runtime._kernel32,
                "UpdateProcThreadAttribute",
                side_effect=fail_handle_update,
            ),
            self.assertRaisesRegex(RuntimeUnavailable, "UpdateProcThreadAttribute"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        self.assertEqual(flags(), before)
        acquired = windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.acquire(timeout=1.0)
        self.assertTrue(acquired, "attached startup lock was not released")
        if acquired:
            windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.release()
        subsequent = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(subsequent.close)
        prepared = subsequent.prepare(
            [sys.executable, "-c", "pass"], cwd=str(ROOT)
        )
        self.assertIn(prepared["containment_id"], subsequent._jobs)

    def test_precreate_command_line_failure_restores_startup_state_and_lock(self):
        runtime = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(runtime.close)
        with (
            mock.patch.object(
                subprocess, "list2cmdline", side_effect=RuntimeError("precreate-injected")
            ),
            self.assertRaisesRegex(RuntimeError, "precreate-injected"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        self.assertEqual(runtime._startup_recoveries, [])
        acquired = windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.acquire(timeout=1.0)
        self.assertTrue(acquired, "attached startup lock was not released")
        if acquired:
            windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.release()

    def test_handle_restoration_failure_is_retained_and_close_retries(self):
        import ctypes
        from ctypes import wintypes

        runtime = WindowsJobRuntime(attached_stdio=True)
        handles = [
            runtime._kernel32.GetStdHandle(value)
            for value in (0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)
        ]
        original = []
        for handle in handles:
            flags = wintypes.DWORD()
            self.assertTrue(
                runtime._kernel32.GetHandleInformation(handle, ctypes.byref(flags))
            )
            original.append(int(flags.value))
            self.assertTrue(runtime._kernel32.SetHandleInformation(handle, 1, 0))

        native_set = runtime._kernel32.SetHandleInformation
        native_create = runtime._kernel32.CreateProcessW
        fail_restoration = True

        def conditional_restore(handle, mask, flags):
            if fail_restoration and int(mask) == 1 and int(flags) == 0:
                ctypes.set_last_error(5)
                return 0
            return native_set(handle, mask, flags)

        try:
            with (
                mock.patch.object(
                    runtime._kernel32,
                    "SetHandleInformation",
                    side_effect=conditional_restore,
                ),
                mock.patch.object(
                    runtime._kernel32,
                    "CreateProcessW",
                    wraps=native_create,
                ) as create_process,
                self.assertRaisesRegex(RuntimeUnavailable, "restoration failed"),
            ):
                runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

            create_process.assert_called_once()
            self.assertEqual(len(runtime._startup_recoveries), 1)
            self.assertTrue(runtime._startup_recoveries[0].cleanup_failed)
            self.assertFalse(
                windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.acquire(timeout=0.2),
                "failed restoration released the attached startup lock",
            )
            self.assertTrue(windows_runtime._ATTACHED_STDIO_CLEANUP_PENDING.is_set())
            with self.assertRaisesRegex(RuntimeUnavailable, "startup cleanup is incomplete"):
                runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

            other = WindowsJobRuntime(attached_stdio=True)
            started = time.monotonic()
            with self.assertRaisesRegex(RuntimeUnavailable, "another runtime"):
                other.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))
            self.assertLess(
                time.monotonic() - started,
                0.5,
                "another runtime blocked on the poisoned process-global lock",
            )
            other.close()

            fail_restoration = False
            runtime.close()
            self.assertEqual(runtime._startup_recoveries, [])
            self.assertFalse(windows_runtime._ATTACHED_STDIO_CLEANUP_PENDING.is_set())
            acquired = windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.acquire(timeout=1.0)
            self.assertTrue(acquired, "retry did not release attached startup lock")
            if acquired:
                windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.release()
        finally:
            fail_restoration = False
            if not runtime._closed:
                runtime.close()
            for handle, flags in zip(handles, original, strict=True):
                self.assertTrue(
                    native_set(handle, 1, flags & 1),
                    "test failed to restore original standard-handle flags",
                )

    def test_attached_lock_wait_is_bounded_before_cleanup_poison_is_visible(self):
        runtime = WindowsJobRuntime(attached_stdio=True)
        self.addCleanup(runtime.close)
        acquired = windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.acquire(timeout=1.0)
        self.assertTrue(acquired)
        try:
            started = time.monotonic()
            with (
                mock.patch.object(
                    windows_runtime, "_ATTACHED_STDIO_LOCK_TIMEOUT_SECONDS", 0.05
                ),
                self.assertRaisesRegex(RuntimeUnavailable, "timed out waiting"),
            ):
                runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertEqual(runtime._startup_recoveries, [])
        finally:
            windows_runtime._ATTACHED_STDIO_SPAWN_LOCK.release()

    def test_create_process_wrapper_exception_retains_job_assigned_recovery(self):
        runtime = WindowsJobRuntime()
        native_create = runtime._kernel32.CreateProcessW

        def create_then_interrupt(*args):
            self.assertTrue(native_create(*args))
            raise KeyboardInterrupt("create-wrapper-injected")

        with (
            mock.patch.object(
                runtime._kernel32,
                "CreateProcessW",
                side_effect=create_then_interrupt,
            ),
            mock.patch.object(runtime._kernel32, "CloseHandle", return_value=0),
            self.assertRaisesRegex(RuntimeUnavailable, "native cleanup was incomplete"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        self.assertEqual(len(runtime._jobs), 1)
        recovery = next(iter(runtime._jobs.values()))
        self.assertTrue(recovery.assigned_to_job)
        self.assertIsNotNone(recovery.process_handle)
        self.assertIsNotNone(recovery.thread_handle)
        self.assertIsNotNone(recovery.job_handle)
        runtime.close()
        self.assertEqual(runtime._jobs, {})

    def test_prepare_postcreation_base_exception_enters_recovery_ownership(self):
        runtime = WindowsJobRuntime()
        with (
            mock.patch.object(
                runtime._observer,
                "observe",
                side_effect=KeyboardInterrupt("post-assignment-injected"),
            ),
            mock.patch.object(runtime._kernel32, "CloseHandle", return_value=0),
            self.assertRaisesRegex(RuntimeUnavailable, "native cleanup was incomplete"),
        ):
            runtime.prepare([sys.executable, "-c", "pass"], cwd=str(ROOT))

        self.assertEqual(len(runtime._jobs), 1)
        recovery = next(iter(runtime._jobs.values()))
        self.assertTrue(recovery.assigned_to_job)
        runtime.close()
        self.assertEqual(runtime._jobs, {})

    def _cleanup_tempdir(self):
        deadline = time.monotonic() + 3.0
        while True:
            try:
                self.tempdir.cleanup()
                return
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._cleanup_tempdir)
        self.directory = Path(self.tempdir.name)

    def wait_for(self, predicate, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.05)
        self.fail("condition did not become true before timeout")

    def test_prepared_process_cannot_execute_until_explicit_resume(self):
        marker = self.directory / "started.txt"
        script = f"import pathlib;pathlib.Path({str(marker)!r}).write_text('started')"

        with WindowsJobRuntime() as runtime:
            prepared = runtime.prepare(
                [sys.executable, "-c", script], cwd=self.directory
            )
            time.sleep(0.1)
            self.assertFalse(marker.exists())

            runtime.resume(prepared["containment_id"])
            self.wait_for(marker.exists)

    def test_prepare_binds_application_name_to_canonical_argv_zero(self):
        with WindowsJobRuntime() as runtime:
            native_create_process = runtime._kernel32.CreateProcessW
            calls = []

            def capture(*args):
                calls.append(args)
                return native_create_process(*args)

            with mock.patch.object(
                runtime._kernel32, "CreateProcessW", side_effect=capture
            ):
                prepared = runtime.prepare(
                    [sys.executable, "-c", "import time;time.sleep(30)"],
                    cwd=self.directory,
                )

            self.assertEqual(len(calls), 1)
            canonical_executable = str(Path(sys.executable).resolve(strict=True))
            self.assertEqual(calls[0][0], canonical_executable)
            self.assertEqual(
                calls[0][1].value,
                subprocess.list2cmdline(
                    [canonical_executable, "-c", "import time;time.sleep(30)"]
                ),
            )
            runtime.terminate(prepared["containment_id"], timeout=5.0)

    def test_prepare_runs_extensionless_pe_by_explicit_application_name(self):
        source = Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"
        executable = self.directory / "extensionless-runtime"
        shutil.copyfile(source, executable)

        with WindowsJobRuntime() as runtime:
            prepared = runtime.prepare([str(executable)], cwd=self.directory)
            self.assertTrue(runtime.observe(prepared["containment_id"])["alive"])
            runtime.terminate(prepared["containment_id"], timeout=5.0)

    def test_exit_code_259_is_not_mistaken_for_liveness(self):
        with WindowsJobRuntime() as runtime:
            started = runtime.spawn(
                [sys.executable, "-c", "import os;os._exit(259)"],
                cwd=self.directory,
            )

            observation = self.wait_for(
                lambda: (
                    current
                    if not (current := runtime.observe(started["containment_id"]))[
                        "alive"
                    ]
                    else None
                ),
                timeout=2.0,
            )

            self.assertFalse(observation["alive"])
            self.assertEqual(observation["exit_code"], 259)

    def test_release_close_handle_failure_retains_retryable_ownership(self):
        with WindowsJobRuntime() as runtime:
            started = runtime.spawn([sys.executable, "-c", "pass"], cwd=str(ROOT))
            self.wait_for(
                lambda: not runtime.observe(started["containment_id"])["alive"]
            )
            self.wait_for(
                lambda: runtime.active_process_count(started["containment_id"]) == 0
            )
            with (
                mock.patch.object(runtime._kernel32, "CloseHandle", return_value=0),
                self.assertRaises(RuntimeUnavailable),
            ):
                runtime.release(started["containment_id"])
            self.assertEqual(runtime.active_process_count(started["containment_id"]), 0)
            runtime.release(started["containment_id"])
            with self.assertRaises(ContainmentNotOwned):
                runtime.active_process_count(started["containment_id"])

    def test_terminate_wait_failed_is_not_reported_as_timeout(self):
        with WindowsJobRuntime() as runtime:
            started = runtime.spawn(
                [sys.executable, "-c", "import time;time.sleep(30)"],
                cwd=str(ROOT),
            )
            with (
                mock.patch.object(
                    runtime._kernel32, "WaitForSingleObject", return_value=0xFFFFFFFF
                ),
                self.assertRaisesRegex(RuntimeUnavailable, "WaitForSingleObject"),
            ):
                runtime.terminate(started["containment_id"], timeout=1.0)
            runtime.terminate(started["containment_id"], timeout=5.0)

    def test_close_wait_failed_retains_state_for_retry(self):
        runtime = WindowsJobRuntime()
        started = runtime.spawn(
            [sys.executable, "-c", "import time;time.sleep(30)"], cwd=str(ROOT)
        )
        with (
            mock.patch.object(
                runtime._kernel32, "WaitForSingleObject", return_value=0xFFFFFFFF
            ),
            self.assertRaisesRegex(RuntimeUnavailable, "WaitForSingleObject"),
        ):
            runtime.close()
        self.assertFalse(runtime._closed)
        self.assertIn(started["containment_id"], runtime._jobs)
        runtime.close()
        self.assertTrue(runtime._closed)

    def test_close_observation_failure_retains_retryable_open_state(self):
        runtime = WindowsJobRuntime()
        self.addCleanup(runtime.close)
        runtime.prepare(
            [sys.executable, "-c", "import time; time.sleep(30)"], cwd=str(ROOT)
        )

        with (
            mock.patch.object(
                runtime._observer,
                "observe",
                side_effect=ObservationUnavailable("observation-injected"),
            ),
            self.assertRaises(ObservationUnavailable),
        ):
            runtime.close()

        self.assertFalse(runtime._closed)
        self.assertEqual(len(runtime._jobs), 1)
        runtime.close()
        self.assertEqual(runtime._jobs, {})

    def test_close_waits_for_every_job_descendant_to_disappear(self):
        child_pid_path = self.directory / "close-child.pid"
        script = (
            "import pathlib,subprocess,sys,time;"
            "child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);"
            f"pathlib.Path({str(child_pid_path)!r}).write_text(str(child.pid));"
            "time.sleep(30)"
        )
        runtime = WindowsJobRuntime()
        self.addCleanup(runtime.close)
        started = runtime.spawn([sys.executable, "-c", script], cwd=self.directory)
        child_pid = int(
            self.wait_for(
                lambda: (
                    child_pid_path.read_text().strip()
                    if child_pid_path.exists()
                    else None
                )
            )
        )
        waited_pids: list[int] = []
        observe = runtime._observer.observe

        def tracked_observe(pid):
            waited_pids.append(pid)
            return observe(pid)

        with mock.patch.object(
            runtime._observer, "observe", side_effect=tracked_observe
        ):
            runtime.close()

        self.assertIn(started["pid"], waited_pids)
        self.assertIn(child_pid, waited_pids)

    def test_suspended_spawn_is_job_contained_and_terminate_reaps_parent_and_child(
        self,
    ):
        child_pid_path = self.directory / "child.pid"
        script = (
            "import pathlib,subprocess,sys,time;"
            "child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
            f"pathlib.Path({str(child_pid_path)!r}).write_text(str(child.pid));"
            "time.sleep(60)"
        )
        observer = LocalProcessObserver()

        with WindowsJobRuntime() as runtime:
            started = runtime.spawn([sys.executable, "-c", script], cwd=self.directory)
            child_pid = int(
                self.wait_for(
                    lambda: (
                        child_pid_path.read_text().strip()
                        if child_pid_path.exists()
                        else None
                    )
                )
            )

            self.assertTrue(runtime.observe(started["containment_id"])["alive"])
            self.assertGreaterEqual(
                runtime.active_process_count(started["containment_id"]), 2
            )
            self.assertIsNotNone(observer.observe(started["pid"]))
            self.assertIsNotNone(observer.observe(child_pid))

            with self.assertRaises(ContainmentNotOwned):
                runtime.terminate("job:not-owned", timeout=1.0)
            self.assertIsNotNone(observer.observe(started["pid"]))

            result = runtime.terminate(started["containment_id"], timeout=5.0)

            self.assertTrue(result["terminated"])
            self.assertEqual(result["active_processes"], 0)
            self.assertEqual(runtime.active_process_count(started["containment_id"]), 0)
            self.wait_for(lambda: observer.observe(child_pid) is None)
            self.wait_for(lambda: observer.observe(started["pid"]) is None)


if __name__ == "__main__":
    unittest.main()
