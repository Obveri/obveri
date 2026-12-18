import hashlib
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.observer import LocalProcessObserver, ObservationUnavailable
from obveri.reconcile import reconcile_lease
from obveri.registry import OwnershipError, Registry

TOKEN = b"0123456789abcdef" * 2


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def active_lease(identity):
    return {
        "schema_version": 1,
        "lease_id": "lease-001",
        "state": "REQUESTED",
        "project_path": "C:/work/obveri",
        "worktree_path": "C:/work/obveri",
        "owner_actor_id": "agent:test",
        "owner_session_id": "session-001",
        "candidate_digest": digest("candidate"),
        "resource_type": "local_process",
        "adapter": "local-observer-v1",
        "assurance_level": "revision_bound",
        "command_digest": digest("command"),
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [],
        "resource_identity": identity,
        "fence_generation": 1,
        "created_at": "2026-11-09T00:00:00Z",
        "updated_at": "2026-11-09T00:00:00Z",
        "expires_at": None,
    }


def register_active(registry, identity):
    registry.register_lease(active_lease(identity), ownership_token=TOKEN)
    for state in ("PREPARING", "STARTING", "ACTIVE"):
        registry.transition(
            "lease-001",
            state,
            reason="test setup",
            expected_generation=1,
            ownership_token=TOKEN,
        )


class FakeObserver:
    def __init__(self, observed):
        self.observed = observed
        self.kill_calls = 0

    def observe(self, pid):
        self.last_pid = pid
        return self.observed

    def kill(self, pid):
        self.kill_calls += 1
        raise AssertionError("Phase 0 reconcile must never kill")


class ReconcileTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows handle close contract")
    def test_observer_handle_close_failure_is_not_silent(self):
        kernel32 = mock.Mock()
        kernel32.OpenProcess.return_value = 123
        kernel32.WaitForSingleObject.return_value = 0

        def set_process_times(_handle, creation, _exit, _kernel, _user):
            ticks = int((time.time() + 11644473600) * 10_000_000)
            creation._obj.dwLowDateTime = ticks & 0xFFFFFFFF
            creation._obj.dwHighDateTime = ticks >> 32
            return 1

        kernel32.GetProcessTimes.side_effect = set_process_times
        kernel32.QueryFullProcessImageNameW.return_value = 0
        kernel32.CloseHandle.return_value = 0
        with (
            mock.patch("obveri.observer.ctypes.WinDLL", return_value=kernel32),
            self.assertRaises(ObservationUnavailable),
        ):
            LocalProcessObserver().observe(os.getpid())

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = Registry.open(Path(self.tmp.name) / "resources.db")
        self.identity = {
            "host_id": "host-001",
            "boot_id": "boot-001",
            "pid": 4242,
            "process_start_time": "2026-11-09T00:00:00Z",
            "executable_path": "C:/Python/python.exe",
            "containment_id": "observe-only:4242",
            "observed_ports": [],
        }

    def tearDown(self):
        self.registry.close()
        self.tmp.cleanup()

    def test_exact_match_is_recorded_without_mutating_or_killing(self):
        register_active(self.registry, self.identity)
        observer = FakeObserver(dict(self.identity))

        result = reconcile_lease(
            self.registry,
            "lease-001",
            observer,
            expected_generation=1,
            ownership_token=TOKEN,
        )

        self.assertEqual(result["classification"], "MATCH")
        self.assertEqual(result["state"], "ACTIVE")
        self.assertEqual(observer.kill_calls, 0)
        observations = self.registry.list_observations("lease-001")
        self.assertEqual(observations[0]["classification"], "MATCH")

    def test_pid_identity_mismatch_quarantines_without_killing(self):
        register_active(self.registry, self.identity)
        mismatch = dict(self.identity, process_start_time="2026-11-09T03:00:00Z")
        observer = FakeObserver(mismatch)

        result = reconcile_lease(
            self.registry,
            "lease-001",
            observer,
            expected_generation=1,
            ownership_token=TOKEN,
        )

        self.assertEqual(result["classification"], "MISMATCH")
        self.assertEqual(result["state"], "QUARANTINED")
        self.assertEqual(observer.kill_calls, 0)

    def test_absent_process_becomes_missing_without_killing(self):
        register_active(self.registry, self.identity)
        observer = FakeObserver(None)

        result = reconcile_lease(
            self.registry,
            "lease-001",
            observer,
            expected_generation=1,
            ownership_token=TOKEN,
        )

        self.assertEqual(result["classification"], "MISSING")
        self.assertEqual(result["state"], "MISSING")
        self.assertEqual(observer.kill_calls, 0)

    def test_state_changing_reconcile_without_credentials_is_fenced_atomically(self):
        register_active(self.registry, self.identity)
        mismatch = dict(self.identity, process_start_time="2026-11-09T03:00:00Z")
        observer = FakeObserver(mismatch)
        before_events = self.registry.list_audit_events("lease-001")
        before_observations = self.registry.list_observations("lease-001")

        with self.assertRaisesRegex(OwnershipError, "^FENCED$"):
            reconcile_lease(self.registry, "lease-001", observer)

        self.assertEqual(self.registry.get_lease("lease-001")["state"], "ACTIVE")
        self.assertEqual(self.registry.list_audit_events("lease-001"), before_events)
        self.assertEqual(
            self.registry.list_observations("lease-001"), before_observations
        )
        self.assertEqual(observer.kill_calls, 0)

    def test_real_observer_can_identify_current_process(self):
        identity = LocalProcessObserver().observe(os.getpid())

        self.assertIsNotNone(identity)
        self.assertEqual(identity["pid"], os.getpid())
        self.assertTrue(identity["host_id"])
        self.assertTrue(identity["boot_id"])
        self.assertTrue(identity["process_start_time"])
        self.assertTrue(identity["containment_id"].startswith("observe-only:"))


if __name__ == "__main__":
    unittest.main()
