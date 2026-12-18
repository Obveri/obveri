from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.broker import BrokerCore
from obveri.broker_actions import GoldenPathActionError, GoldenPathActions
from obveri.broker_state import BrokerStateStore, BrokerStateUnavailable
from obveri.observer import LocalProcessObserver
from obveri.registry import Registry, RegistryUnavailable
from obveri.windows_runtime import (
    ContainmentNotOwned,
    RuntimeUnavailable,
    WindowsJobRuntime,
)


@unittest.skipUnless(sys.platform == "win32", "Windows Golden Path contract")
class GoldenPathActionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.directory = Path(self.tempdir.name)
        self.registry = Registry.open(self.directory / "resources.db")
        self.addCleanup(self.registry.close)
        self.state = BrokerStateStore.open(
            self.directory / "broker", broker_epoch="epoch-test"
        )
        self.addCleanup(self.state.close)
        self.runtime = WindowsJobRuntime()
        self.addCleanup(self.runtime.close)
        self.actions = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=self.runtime,
        )

    def start_payload(self):
        return {
            "lease_id": "lease-golden-001",
            "project_path": str(self.directory),
            "worktree_path": str(self.directory),
            "owner_actor_id": "agent:test",
            "owner_session_id": "session:test",
            "candidate_digest": hashlib.sha256(b"candidate").hexdigest(),
            "argv": [sys.executable, "-c", "import time;time.sleep(60)"],
            "cwd": str(self.directory),
            "declared_ports": [],
            "risk_class": "low",
        }

    @staticmethod
    def evidence_digest(value):
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def test_readiness_block_prevents_preflight_runtime_and_lease_write(self):
        required_names = (
            "package",
            "platform",
            "launcher:obveri",
            "launcher:obveri-broker",
            "registry_path",
            "state_directory",
            "receipt_directory",
        )
        blocked_report = {
            "schema_version": 1,
            "ok": False,
            "summary": {"pass": 6, "warn": 0, "block": 1, "total": 7},
            "checks": [
                {
                    "name": name,
                    "status": "BLOCK" if name == "launcher:obveri" else "PASS",
                    "detail": "blocked" if name == "launcher:obveri" else "ready",
                }
                for name in required_names
            ],
            "read_only": True,
        }
        actions = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=self.runtime,
            readiness_probe=lambda: blocked_report,
        )

        with (
            mock.patch("obveri.broker_actions.preflight_scope") as preflight,
            mock.patch.object(self.runtime, "prepare") as prepare,
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            actions.start(self.start_payload())

        self.assertEqual(blocked.exception.code, "READINESS_BLOCKED")
        preflight.assert_not_called()
        prepare.assert_not_called()
        self.assertEqual(self.registry.list_leases(), [])
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_readiness_pass_returns_sanitized_digest_evidence(self):
        required_names = (
            "package",
            "platform",
            "launcher:obveri",
            "launcher:obveri-broker",
            "registry_path",
            "state_directory",
            "receipt_directory",
        )
        report = {
            "schema_version": 1,
            "ok": True,
            "summary": {"pass": 6, "warn": 1, "block": 0, "total": 7},
            "checks": [
                {
                    "name": name,
                    "status": "WARN" if name == "platform" else "PASS",
                    "detail": (
                        "sensitive-marker-must-not-be-journaled"
                        if name == "launcher:obveri"
                        else "ready"
                    ),
                    "evidence": {"path": "C:/private/operator/bin/obveri.exe"},
                }
                for name in required_names
            ],
            "read_only": True,
        }
        actions = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=self.runtime,
            readiness_probe=lambda: report,
        )

        request_id = "readiness-start-0001"
        response = BrokerCore(
            actions=actions.action_map(),
            broker_epoch="epoch-test",
            journal=self.state,
        ).handle(
            {
                "protocol_version": 1,
                "request_id": request_id,
                "action": "start",
                "payload": self.start_payload(),
            }
        )
        self.assertTrue(response["ok"], response)
        started = response["result"]
        self.addCleanup(
            actions.closeout,
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            },
        )

        evidence = started["readiness"]
        self.assertEqual(evidence["schema_version"], 1)
        self.assertEqual(evidence["policy_version"], "broker-start-readiness-v1")
        self.assertEqual(evidence["lease_id"], started["lease_id"])
        self.assertEqual(evidence["candidate_digest"], started["candidate_digest"])
        self.assertEqual(evidence["summary"], report["summary"])
        self.assertEqual(evidence["report_digest"], self.evidence_digest(report))
        self.assertRegex(evidence["observed_at"], r"Z$")
        encoded = json.dumps(evidence, sort_keys=True)
        self.assertNotIn("checks", evidence)
        self.assertNotIn("sensitive-marker", encoded)
        self.assertNotIn("private/operator", encoded)
        record = self.state.request_record(request_id)
        self.assertEqual(record["status"], "COMPLETED")
        self.assertEqual(record["response"], response)
        journal_encoded = json.dumps(record, sort_keys=True)
        durable_state = self.state.path.read_text(encoding="utf-8")
        for persisted in (journal_encoded, durable_state):
            self.assertNotIn("sensitive-marker", persisted)
            self.assertNotIn("private/operator", persisted)

    def test_readiness_report_missing_required_checks_fails_closed(self):
        incomplete = {
            "schema_version": 1,
            "ok": True,
            "summary": {"pass": 0, "warn": 0, "block": 0, "total": 0},
            "checks": [],
            "read_only": True,
        }
        actions = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=self.runtime,
            readiness_probe=lambda: incomplete,
        )

        with (
            mock.patch.object(self.runtime, "prepare") as prepare,
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            actions.start(self.start_payload())

        self.assertEqual(blocked.exception.code, "READINESS_BLOCKED")
        prepare.assert_not_called()

    def test_readiness_report_with_unexpected_check_fails_closed(self):
        required_names = (
            "package",
            "platform",
            "launcher:obveri",
            "launcher:obveri-broker",
            "registry_path",
            "state_directory",
            "receipt_directory",
        )
        for unexpected_status in ("PASS", "WARN", "BLOCK"):
            with self.subTest(unexpected_status=unexpected_status):
                statuses = ["PASS"] * len(required_names) + [unexpected_status]
                report = {
                    "schema_version": 1,
                    "ok": unexpected_status != "BLOCK",
                    "summary": {
                        "pass": statuses.count("PASS"),
                        "warn": statuses.count("WARN"),
                        "block": statuses.count("BLOCK"),
                        "total": len(statuses),
                    },
                    "checks": [
                        {"name": name, "status": "PASS", "detail": "ready"}
                        for name in required_names
                    ]
                    + [
                        {
                            "name": "unexpected:future",
                            "status": unexpected_status,
                            "detail": "undefined policy check",
                        }
                    ],
                    "read_only": True,
                }
                actions = GoldenPathActions(
                    registry=self.registry,
                    state=self.state,
                    runtime=self.runtime,
                    readiness_probe=lambda report=report: report,
                )

                with (
                    mock.patch(
                        "obveri.broker_actions.preflight_scope",
                        side_effect=AssertionError("unexpected check reached preflight"),
                    ) as preflight,
                    mock.patch.object(self.runtime, "prepare") as prepare,
                    self.assertRaises(GoldenPathActionError) as blocked,
                ):
                    actions.start(self.start_payload())

                self.assertEqual(blocked.exception.code, "READINESS_BLOCKED")
                preflight.assert_not_called()
                prepare.assert_not_called()

    def test_readiness_probe_failure_is_redacted_and_blocks_before_runtime(self):
        def broken_probe():
            raise RuntimeError("sensitive-probe-internal-marker")

        actions = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=self.runtime,
            readiness_probe=broken_probe,
        )

        with (
            mock.patch.object(self.runtime, "prepare") as prepare,
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            actions.start(self.start_payload())

        self.assertEqual(blocked.exception.code, "READINESS_BLOCKED")
        self.assertEqual(str(blocked.exception), "readiness evidence is unavailable")
        self.assertNotIn("sensitive-probe", str(blocked.exception))
        prepare.assert_not_called()

    def test_registry_failure_after_prepare_is_compensated_without_orphan(self):
        observer = LocalProcessObserver()
        prepared = []
        original_prepare = self.runtime.prepare

        def capture_prepare(*args, **kwargs):
            identity = original_prepare(*args, **kwargs)
            prepared.append(identity)
            return identity

        with (
            mock.patch.object(self.runtime, "prepare", side_effect=capture_prepare),
            mock.patch.object(
                self.registry, "register_lease", side_effect=RuntimeError("injected")
            ),
            self.assertRaisesRegex(GoldenPathActionError, "compensated"),
        ):
            self.actions.start(self.start_payload())

        identity = prepared[0]
        self.assertIsNone(observer.observe(identity["pid"]))
        self.assertEqual(self.registry.list_leases(), [])
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_control_write_failure_releases_terminated_containment(self):
        prepared: list[dict] = []
        original_prepare = self.runtime.prepare

        def capture_prepare(*args, **kwargs):
            identity = original_prepare(*args, **kwargs)
            prepared.append(identity)
            return identity

        with (
            mock.patch.object(self.runtime, "prepare", side_effect=capture_prepare),
            mock.patch.object(
                self.state,
                "put_lease_control",
                side_effect=RuntimeError("injected control write failure"),
            ),
            self.assertRaisesRegex(GoldenPathActionError, "compensated"),
        ):
            self.actions.start(self.start_payload())

        self.assertEqual(len(prepared), 1)
        with self.assertRaises(ContainmentNotOwned):
            self.runtime.observe(prepared[0]["containment_id"])
        self.assertEqual(self.registry.list_leases(), [])
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_failed_compensation_retains_control_for_nonterminal_lease(self):
        with (
            mock.patch.object(
                self.registry,
                "transition",
                side_effect=RuntimeError("injected transition failure"),
            ),
            self.assertRaisesRegex(GoldenPathActionError, "could not be proven"),
        ):
            self.actions.start(self.start_payload())

        lease = self.registry.get_lease("lease-golden-001")
        self.assertEqual(lease["state"], "REQUESTED")
        self.assertIn("lease-golden-001", self.state.snapshot()["leases"])

    def test_broker_child_does_not_inherit_unapproved_environment_secrets(self):
        marker = self.directory / "environment.txt"
        payload = self.start_payload()
        payload["argv"] = [
            sys.executable,
            "-c",
            (
                "import os,time,pathlib;"
                f"pathlib.Path({str(marker)!r}).write_text("
                "os.environ.get('OBVERI_SECRET_SENTINEL','missing'));"
                "time.sleep(60)"
            ),
        ]
        previous = os.environ.get("OBVERI_SECRET_SENTINEL")
        os.environ["OBVERI_SECRET_SENTINEL"] = "must-not-cross-boundary"
        try:
            started = self.actions.start(payload)
        finally:
            if previous is None:
                os.environ.pop("OBVERI_SECRET_SENTINEL", None)
            else:
                os.environ["OBVERI_SECRET_SENTINEL"] = previous
        deadline = time.monotonic() + 5
        marker_content = ""
        while time.monotonic() < deadline:
            if marker.exists():
                marker_content = marker.read_text(encoding="utf-8")
                if marker_content:
                    break
            time.sleep(0.01)
        self.assertEqual(marker_content, "missing")
        self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )

    def test_naturally_exited_command_can_be_closed_with_receipt(self):
        marker = self.directory / "finite.txt"
        payload = self.start_payload()
        payload["argv"] = [
            sys.executable,
            "-c",
            f"import pathlib;pathlib.Path({str(marker)!r}).write_text('done')",
        ]
        started = self.actions.start(payload)
        deadline = time.monotonic() + 5
        while self.runtime.observe(started["containment_id"])["alive"]:
            if time.monotonic() >= deadline:
                self.fail("finite command did not exit")
            time.sleep(0.01)

        status = self.actions.status({"lease_id": started["lease_id"]})
        self.assertEqual(status["classification"], "EXITED")
        self.assertEqual(status["state"], "DRAINING")
        repeated = self.actions.status({"lease_id": started["lease_id"]})
        self.assertEqual(repeated["classification"], "EXITED")
        self.assertEqual(repeated["state"], "DRAINING")

        closed = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        self.assertEqual(closed["state"], "CLOSED")
        self.assertTrue(Path(closed["receipt_path"]).is_file())
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_exited_probe_is_read_only_until_status_persists_transition(self):
        marker = self.directory / "probe-finite.txt"
        payload = self.start_payload()
        payload["argv"] = [
            sys.executable,
            "-c",
            f"import pathlib;pathlib.Path({str(marker)!r}).write_text('done')",
        ]
        started = self.actions.start(payload)
        self.addCleanup(
            self.actions.closeout,
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            },
        )
        deadline = time.monotonic() + 5
        while self.runtime.observe(started["containment_id"])["alive"]:
            if time.monotonic() >= deadline:
                self.fail("finite command did not exit")
            time.sleep(0.01)
        observations_before = self.registry.list_observations(started["lease_id"])
        audit_before = self.registry.list_audit_events(started["lease_id"])

        probe = self.actions.probe({"lease_id": started["lease_id"]})

        self.assertEqual(probe["classification"], "EXITED")
        self.assertEqual(probe["state"], "ACTIVE")
        self.assertEqual(
            self.registry.list_observations(started["lease_id"]),
            observations_before,
        )
        self.assertEqual(
            self.registry.list_audit_events(started["lease_id"]),
            audit_before,
        )

        status = self.actions.status({"lease_id": started["lease_id"]})

        self.assertEqual(status["classification"], "EXITED")
        self.assertEqual(status["state"], "DRAINING")
        self.assertEqual(
            len(self.registry.list_observations(started["lease_id"])),
            len(observations_before) + 1,
        )
        self.assertEqual(
            len(self.registry.list_audit_events(started["lease_id"])),
            len(audit_before) + 1,
        )

    def test_status_records_exact_heartbeat_and_closeout_verifies_cleanup(self):
        started = self.actions.start(self.start_payload())
        heartbeat = self.actions.status({"lease_id": started["lease_id"]})

        self.assertEqual(heartbeat["classification"], "MATCH")
        self.assertEqual(heartbeat["state"], "ACTIVE")
        self.assertEqual(
            self.registry.list_observations(started["lease_id"])[0]["classification"],
            "MATCH",
        )

        closed = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )

        self.assertEqual(closed["state"], "CLOSED")
        self.assertTrue(closed["cleanup_verified"])
        receipt_path = Path(closed["receipt_path"])
        receipt_raw = receipt_path.read_bytes()
        receipt = json.loads(receipt_raw)
        self.assertEqual(
            hashlib.sha256(receipt_raw).hexdigest(), closed["receipt_digest"]
        )
        self.assertEqual(receipt["candidate_digest"], started["candidate_digest"])
        self.assertEqual(receipt["lifecycle"]["final_state"], "CLOSED")
        self.assertTrue(receipt["integrity"]["registry_audit_verified"])
        self.assertEqual(receipt["cleanup"]["evidence_scope"], "point_in_time")
        self.assertTrue(receipt["cleanup"]["job_empty"])
        self.assertEqual(receipt["cleanup"]["job_active_processes"], 0)
        for field in ("job_observed_at", "pid_observed_at", "ports_observed_at"):
            self.assertRegex(receipt["cleanup"][field], r"Z$")
        self.assertLessEqual(
            receipt["cleanup"]["job_observed_at"],
            receipt["cleanup"]["pid_observed_at"],
        )
        self.assertLessEqual(
            receipt["cleanup"]["pid_observed_at"],
            receipt["cleanup"]["ports_observed_at"],
        )
        self.assertIsNone(receipt["cleanup"]["pid_snapshot"])
        self.assertEqual(receipt["cleanup"]["declared_ports_snapshot"], {})
        self.assertIsNone(LocalProcessObserver().observe(started["pid"]))
        self.assertEqual(
            self.registry.get_lease(started["lease_id"])["state"], "CLOSED"
        )
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_probe_matches_authoritative_identity_without_durable_growth(self):
        started = self.actions.start(self.start_payload())
        self.addCleanup(
            self.actions.closeout,
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            },
        )
        observations_before = self.registry.list_observations(started["lease_id"])
        audit_before = self.registry.list_audit_events(started["lease_id"])

        for _ in range(256):
            result = self.actions.probe({"lease_id": started["lease_id"]})
            self.assertEqual(result["classification"], "MATCH")
            self.assertEqual(result["state"], "ACTIVE")
            self.assertEqual(result["pid"], started["pid"])
            self.assertEqual(result["candidate_digest"], started["candidate_digest"])

        self.assertEqual(
            self.registry.list_observations(started["lease_id"]),
            observations_before,
        )
        self.assertEqual(
            self.registry.list_audit_events(started["lease_id"]),
            audit_before,
        )

    def test_receipt_retry_uses_release_tombstone_after_control_removal_failure(self):
        started = self.actions.start(self.start_payload())
        with (
            mock.patch.object(
                self.state,
                "remove_lease_control",
                side_effect=BrokerStateUnavailable("injected"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(blocked.exception.code, "RELEASE_PENDING")
        self.assertEqual(
            self.registry.get_lease(started["lease_id"])["state"], "CLOSED"
        )
        control = self.state.get_lease_control(started["lease_id"])
        self.assertEqual(control["release_state"], "RELEASE_PENDING")
        self.assertIsNotNone(control["receipt_digest"])
        with self.assertRaises(ContainmentNotOwned):
            self.runtime.active_process_count(started["containment_id"])
        receipt_path = Path(control["receipt_path"])
        original_receipt = receipt_path.read_bytes()
        receipt_path.write_text("{}", encoding="utf-8")
        with self.assertRaises(GoldenPathActionError) as tampered:
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(tampered.exception.code, "EVIDENCE_BLOCKED")
        self.assertEqual(
            self.state.get_lease_control(started["lease_id"])["release_state"],
            "RELEASE_PENDING",
        )
        receipt_path.write_bytes(original_receipt)
        retried = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        self.assertTrue(retried["cleanup_verified"])
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_planted_receipt_cannot_release_closed_authority(self):
        started = self.actions.start(self.start_payload())
        control = self.state.get_lease_control(started["lease_id"])
        lease = self.registry.get_lease(started["lease_id"])
        for target in ("DRAINING", "CLEANING"):
            lease = self.registry.transition(
                lease["lease_id"],
                target,
                reason="test fixture forced closeout",
                expected_generation=control["fence_generation"],
                ownership_token=control["ownership_token"],
            )
        self.runtime.terminate(control["containment_id"], timeout=5.0)
        self.registry.transition(
            lease["lease_id"],
            "CLOSED",
            reason="test fixture forced closed",
            expected_generation=control["fence_generation"],
            ownership_token=control["ownership_token"],
        )
        self.actions.receipts.write(
            {
                "format_version": 1,
                "kind": "obveri.closeout.v1",
                "lease_id": started["lease_id"],
                "candidate_digest": "f" * 64,
            }
        )

        with self.assertRaises(GoldenPathActionError) as blocked:
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")
        retained = self.state.get_lease_control(started["lease_id"])
        self.assertEqual(retained["release_state"], "OWNED")

    def test_complete_forged_receipt_cannot_contradict_live_declared_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            declared_port = probe.getsockname()[1]
        payload = self.start_payload()
        payload["declared_ports"] = [declared_port]
        started = self.actions.start(payload)
        control = self.state.get_lease_control(started["lease_id"])
        lease = self.registry.get_lease(started["lease_id"])
        for target in ("DRAINING", "CLEANING"):
            lease = self.registry.transition(
                lease["lease_id"],
                target,
                reason="test fixture forced closeout",
                expected_generation=control["fence_generation"],
                ownership_token=control["ownership_token"],
            )
        self.runtime.terminate(control["containment_id"], timeout=5.0)
        lease = self.registry.transition(
            lease["lease_id"],
            "CLOSED",
            reason="test fixture forced closed",
            expected_generation=control["fence_generation"],
            ownership_token=control["ownership_token"],
        )
        forged = {
            "format_version": 1,
            "kind": "obveri.closeout.v1",
            "lease_id": lease["lease_id"],
            "candidate_digest": lease["candidate_digest"],
            "command_digest": lease["command_digest"],
            "fence_generation": lease["fence_generation"],
            "resource_identity": {
                key: lease["resource_identity"][key]
                for key in ("pid", "process_start_time", "containment_id")
            },
            "lifecycle": {
                "created_at": lease["created_at"],
                "closed_at": lease["updated_at"],
                "final_state": "CLOSED",
            },
            "cleanup": {
                "job_termination_requested": True,
                "evidence_scope": "point_in_time",
                "job_empty": True,
                "job_active_processes": 0,
                "job_observed_at": "2000-01-01T00:00:00Z",
                "pid_absent": True,
                "pid_snapshot": None,
                "pid_observed_at": "2000-01-01T00:00:01Z",
                "declared_ports_absent": True,
                "declared_ports_snapshot": {str(declared_port): []},
                "ports_observed_at": "2000-01-01T00:00:02Z",
            },
            "integrity": {
                "registry_audit_verified": True,
                "audit_events_digest": self.evidence_digest(
                    self.registry.list_audit_events(lease["lease_id"])
                ),
                "observations_digest": self.evidence_digest(
                    self.registry.list_observations(lease["lease_id"])
                ),
            },
        }
        self.actions.receipts.write(forged)

        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            listener.bind(("127.0.0.1", declared_port))
            listener.listen(1)
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")
        retained = self.state.get_lease_control(started["lease_id"])
        self.assertEqual(retained["release_state"], "OWNED")

    def test_forged_receipt_cannot_replay_after_authority_retirement(self):
        started = self.actions.start(self.start_payload())
        closed = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        Path(closed["receipt_path"]).unlink()
        self.actions.receipts.write(
            {
                "format_version": 1,
                "kind": "obveri.closeout.v1",
                "lease_id": started["lease_id"],
                "candidate_digest": "f" * 64,
            }
        )

        with self.assertRaises(GoldenPathActionError) as blocked:
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")
        self.assertNotIn(started["lease_id"], self.state.snapshot()["leases"])

    def test_receipt_retry_retains_authority_when_runtime_release_fails(self):
        started = self.actions.start(self.start_payload())
        with (
            mock.patch.object(
                self.runtime,
                "release",
                side_effect=RuntimeUnavailable("injected release failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(blocked.exception.code, "RELEASE_PENDING")
        control = self.state.get_lease_control(started["lease_id"])
        self.assertEqual(control["release_state"], "RELEASE_PENDING")
        self.assertEqual(
            self.runtime.active_process_count(started["containment_id"]), 0
        )
        retried = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        self.assertTrue(retried["cleanup_verified"])
        self.assertEqual(self.state.snapshot()["leases"], {})
        with self.assertRaises(ContainmentNotOwned):
            self.runtime.active_process_count(started["containment_id"])

    def test_release_tombstone_holds_receipt_deny_write_lock_until_retirement(self):
        started = self.actions.start(self.start_payload())
        with (
            mock.patch.object(
                self.runtime,
                "release",
                side_effect=RuntimeUnavailable("injected release failure"),
            ),
            self.assertRaises(GoldenPathActionError),
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        control = self.state.get_lease_control(started["lease_id"])
        receipt_path = Path(control["receipt_path"])
        original_release = self.runtime.release
        mutation_blocked: set[str] = set()

        def mutate_during_release(containment_id):
            for operation, mutate in (
                ("write", lambda: receipt_path.write_bytes(b"{}\n")),
                ("delete", receipt_path.unlink),
            ):
                try:
                    mutate()
                except PermissionError:
                    mutation_blocked.add(operation)
            return original_release(containment_id)

        with mock.patch.object(
            self.runtime, "release", side_effect=mutate_during_release
        ):
            closed = self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(mutation_blocked, {"write", "delete"})
        self.assertTrue(closed["cleanup_verified"])
        self.assertEqual(
            hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
            closed["receipt_digest"],
        )
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_terminal_closed_status_and_closeout_are_stable_without_control(self):
        started = self.actions.start(self.start_payload())
        closed = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )

        status = self.actions.status({"lease_id": started["lease_id"]})
        repeated = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        self.assertEqual(status["state"], "CLOSED")
        self.assertEqual(status["classification"], "TERMINAL")
        self.assertEqual(repeated["receipt_digest"], closed["receipt_digest"])

    def test_compensated_start_failed_status_is_stable_without_control(self):
        payload = self.start_payload()
        with (
            mock.patch.object(
                self.runtime,
                "resume",
                side_effect=RuntimeUnavailable("injected resume failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.start(payload)

        self.assertEqual(blocked.exception.code, "START_FAILED")
        status = self.actions.status({"lease_id": payload["lease_id"]})
        self.assertEqual(status["state"], "START_FAILED")
        self.assertEqual(status["classification"], "TERMINAL")

    def test_start_drains_release_tombstone_after_compensation_remove_failure(self):
        payload = self.start_payload()
        with (
            mock.patch.object(
                self.registry,
                "register_lease",
                side_effect=RuntimeError("injected registry failure"),
            ),
            mock.patch.object(
                self.state,
                "remove_lease_control",
                side_effect=BrokerStateUnavailable("injected removal failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.start(payload)

        self.assertEqual(blocked.exception.code, "START_COMPENSATION_INCOMPLETE")
        pending = self.state.get_lease_control(payload["lease_id"])
        self.assertEqual(pending["release_state"], "RELEASE_PENDING")
        self.assertIsNone(pending["receipt_digest"])
        with self.assertRaises(ContainmentNotOwned):
            self.runtime.active_process_count(pending["containment_id"])

        successor_payload = self.start_payload()
        successor_payload["lease_id"] = "lease-successor"
        successor = self.actions.start(successor_payload)
        self.assertNotIn(payload["lease_id"], self.state.snapshot()["leases"])
        self.actions.closeout(
            {
                "lease_id": successor["lease_id"],
                "candidate_digest": successor["candidate_digest"],
            }
        )

    def test_broker_restart_fails_closed_to_missing_after_job_close(self):
        started = self.actions.start(self.start_payload())
        self.runtime.close()
        replacement_runtime = WindowsJobRuntime()
        self.addCleanup(replacement_runtime.close)
        replacement = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=replacement_runtime,
        )

        result = replacement.status({"lease_id": started["lease_id"]})

        self.assertEqual(result["classification"], "MISSING")
        self.assertEqual(result["state"], "MISSING")
        self.assertIsNone(LocalProcessObserver().observe(started["pid"]))
        self.assertEqual(
            self.state.get_lease_control(started["lease_id"])["release_state"],
            "LOST",
        )

    def test_lost_authority_retirement_failure_is_repaired_by_terminal_status_retry(self):
        started = self.actions.start(self.start_payload())
        self.runtime.close()
        replacement_runtime = WindowsJobRuntime()
        self.addCleanup(replacement_runtime.close)
        replacement = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=replacement_runtime,
        )

        with (
            mock.patch.object(
                self.state,
                "mark_authority_lost",
                side_effect=OSError("injected persistence failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            replacement.status({"lease_id": started["lease_id"]})

        self.assertEqual(blocked.exception.code, "AUTHORITY_RETIREMENT_PENDING")
        self.assertEqual(
            self.registry.get_lease(started["lease_id"])["state"], "MISSING"
        )
        self.assertEqual(
            self.state.get_lease_control(started["lease_id"])["release_state"],
            "OWNED",
        )

        repaired = replacement.status({"lease_id": started["lease_id"]})
        self.assertEqual(
            (repaired["classification"], repaired["state"]),
            ("MISSING", "MISSING"),
        )
        self.assertEqual(
            self.state.get_lease_control(started["lease_id"])["release_state"],
            "LOST",
        )

    def test_lost_authority_can_reobserve_quarantined_pid_until_missing(self):
        started = self.actions.start(self.start_payload())
        self.runtime.close()
        replacement_runtime = WindowsJobRuntime()
        self.addCleanup(replacement_runtime.close)
        replacement = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=replacement_runtime,
        )
        reused_identity = dict(
            self.registry.get_lease(started["lease_id"])["resource_identity"]
        )
        reused_identity["process_start_time"] = "2099-01-01T00:00:00.000000Z"

        with mock.patch(
            "obveri.broker_actions.LocalProcessObserver.observe",
            side_effect=[reused_identity, reused_identity, None, None],
        ):
            quarantined = replacement.status({"lease_id": started["lease_id"]})
            self.assertEqual(
                (quarantined["classification"], quarantined["state"]),
                ("MISMATCH", "QUARANTINED"),
            )
            observation_count = len(
                self.registry.list_observations(started["lease_id"])
            )
            repeated = replacement.status({"lease_id": started["lease_id"]})
            self.assertEqual(
                (repeated["classification"], repeated["state"]),
                ("MISMATCH", "QUARANTINED"),
            )
            self.assertEqual(
                len(self.registry.list_observations(started["lease_id"])),
                observation_count,
            )
            draining = replacement.status({"lease_id": started["lease_id"]})
            self.assertEqual(
                (draining["classification"], draining["state"]),
                ("MISSING", "DRAINING"),
            )
            with (
                mock.patch.object(
                    replacement_runtime,
                    "terminate",
                    side_effect=AssertionError("LOST closeout called terminate"),
                ) as terminate,
                self.assertRaises(GoldenPathActionError) as blocked,
            ):
                replacement.closeout(
                    {
                        "lease_id": started["lease_id"],
                        "candidate_digest": started["candidate_digest"],
                    }
                )
            self.assertEqual(blocked.exception.code, "AUTHORITY_UNAVAILABLE")
            terminate.assert_not_called()
            self.assertEqual(
                self.registry.get_lease(started["lease_id"])["state"], "DRAINING"
            )
            missing = replacement.status({"lease_id": started["lease_id"]})

        self.assertEqual(
            (missing["classification"], missing["state"]),
            ("MISSING", "MISSING"),
        )
        self.assertEqual(
            self.state.get_lease_control(started["lease_id"])["release_state"],
            "LOST",
        )

    def test_cleanup_blocked_restart_transitions_to_repeatable_missing(self):
        started = self.actions.start(self.start_payload())
        with (
            mock.patch.object(
                self.runtime, "terminate", side_effect=RuntimeError("injected")
            ),
            self.assertRaises(GoldenPathActionError),
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(
            self.registry.get_lease(started["lease_id"])["state"],
            "CLEANUP_BLOCKED",
        )
        self.runtime.close()
        replacement_runtime = WindowsJobRuntime()
        self.addCleanup(replacement_runtime.close)
        replacement = GoldenPathActions(
            registry=self.registry,
            state=self.state,
            runtime=replacement_runtime,
        )

        first = replacement.status({"lease_id": started["lease_id"]})
        second = replacement.status({"lease_id": started["lease_id"]})

        self.assertEqual(
            (first["classification"], first["state"]), ("MISSING", "MISSING")
        )
        self.assertEqual(
            (second["classification"], second["state"]), ("MISSING", "MISSING")
        )

    def test_wrong_candidate_cannot_close_or_kill_owned_process(self):
        started = self.actions.start(self.start_payload())

        with self.assertRaisesRegex(
            GoldenPathActionError, "candidate digest"
        ) as blocked:
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": hashlib.sha256(b"other").hexdigest(),
                }
            )
        self.assertEqual(blocked.exception.code, "CANDIDATE_MISMATCH")

        self.assertEqual(
            self.registry.get_lease(started["lease_id"])["state"], "ACTIVE"
        )
        self.assertTrue(self.runtime.observe(started["containment_id"])["alive"])

    def test_unproven_termination_becomes_cleanup_blocked_and_keeps_authority(self):
        started = self.actions.start(self.start_payload())

        with (
            mock.patch.object(
                self.runtime, "terminate", side_effect=RuntimeError("injected")
            ),
            self.assertRaisesRegex(
                GoldenPathActionError, "could not be proven"
            ) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(blocked.exception.code, "CLEANUP_BLOCKED")

        self.assertEqual(
            self.registry.get_lease(started["lease_id"])["state"],
            "CLEANUP_BLOCKED",
        )
        self.assertIn(started["lease_id"], self.state.snapshot()["leases"])
        self.assertTrue(self.runtime.observe(started["containment_id"])["alive"])

        closed = self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        self.assertEqual(closed["state"], "CLOSED")
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_cleanup_retry_survives_observer_failure_after_job_termination(self):
        started = self.actions.start(self.start_payload())
        with mock.patch(
            "obveri.broker_actions.LocalPortObserver.listening_pids",
            side_effect=[RuntimeError("transient observer failure"), {}, {}],
        ):
            with self.assertRaisesRegex(GoldenPathActionError, "could not be proven"):
                self.actions.closeout(
                    {
                        "lease_id": started["lease_id"],
                        "candidate_digest": started["candidate_digest"],
                    }
                )
            self.assertEqual(
                self.registry.get_lease(started["lease_id"])["state"],
                "CLEANUP_BLOCKED",
            )
            self.assertFalse(self.runtime.observe(started["containment_id"])["alive"])

            status = self.actions.status({"lease_id": started["lease_id"]})
            self.assertEqual(status["classification"], "EXITED")
            self.assertEqual(status["state"], "CLEANUP_BLOCKED")

            closed = self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(closed["state"], "CLOSED")
        self.assertEqual(self.state.snapshot()["leases"], {})

    def test_receipt_is_blocked_until_entire_job_is_empty(self):
        started = self.actions.start(self.start_payload())
        with (
            mock.patch.object(
                self.runtime,
                "terminate",
                return_value={
                    "containment_id": started["containment_id"],
                    "terminated": True,
                    "active_processes": 0,
                },
            ),
            mock.patch.object(self.runtime, "active_process_count", return_value=1),
            mock.patch(
                "obveri.broker_actions.LocalProcessObserver.observe",
                return_value=None,
            ),
            mock.patch(
                "obveri.broker_actions.LocalPortObserver.listening_pids",
                return_value={},
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )

        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")
        self.assertIn(started["lease_id"], self.state.snapshot()["leases"])

    def test_receipt_commit_failure_is_recoverable_on_retry(self):
        started = self.actions.start(self.start_payload())
        payload = {
            "lease_id": started["lease_id"],
            "candidate_digest": started["candidate_digest"],
        }
        original_commit = self.registry.commit_closeout_receipt
        with (
            mock.patch.object(
                self.registry,
                "commit_closeout_receipt",
                side_effect=RegistryUnavailable("injected interrupted commitment"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(payload)
        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")
        self.assertEqual(self.registry.get_lease(started["lease_id"])["state"], "CLOSED")
        self.assertEqual(len(list(self.actions.receipts.directory.glob("sha256-*.json"))), 1)

        with mock.patch.object(
            self.registry, "commit_closeout_receipt", side_effect=original_commit
        ):
            closed = self.actions.closeout(payload)

        self.assertEqual(closed["state"], "CLOSED")
        self.assertEqual(self.state.snapshot()["leases"], {})
        self.assertEqual(len(list(self.actions.receipts.directory.glob("sha256-*.json"))), 1)

    def test_raw_sqlite_receipt_commit_failure_has_stable_evidence_code(self):
        started = self.actions.start(self.start_payload())
        with (
            mock.patch.object(
                self.registry,
                "commit_closeout_receipt",
                side_effect=sqlite3.OperationalError("injected database failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")

    def test_closed_receipt_registry_failure_has_stable_evidence_code(self):
        started = self.actions.start(self.start_payload())
        self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        with (
            mock.patch.object(
                self.registry,
                "verify_audit_chain",
                side_effect=RegistryUnavailable("injected registry failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")

    def test_closed_receipt_filesystem_failure_has_stable_evidence_code(self):
        started = self.actions.start(self.start_payload())
        self.actions.closeout(
            {
                "lease_id": started["lease_id"],
                "candidate_digest": started["candidate_digest"],
            }
        )
        with (
            mock.patch.object(
                self.actions.receipts,
                "find_for_lease",
                side_effect=OSError("injected read failure"),
            ),
            self.assertRaises(GoldenPathActionError) as blocked,
        ):
            self.actions.closeout(
                {
                    "lease_id": started["lease_id"],
                    "candidate_digest": started["candidate_digest"],
                }
            )
        self.assertEqual(blocked.exception.code, "EVIDENCE_BLOCKED")

    def test_missing_status_authority_has_stable_safe_code(self):
        with self.assertRaises(GoldenPathActionError) as blocked:
            self.actions.status({"lease_id": "lease-missing"})
        self.assertEqual(blocked.exception.code, "AUTHORITY_UNAVAILABLE")

    def test_missing_control_authority_has_stable_safe_code(self):
        started = self.actions.start(self.start_payload())
        self.state.remove_lease_control(started["lease_id"])

        with self.assertRaises(GoldenPathActionError) as blocked:
            self.actions.status({"lease_id": started["lease_id"]})

        self.assertEqual(blocked.exception.code, "AUTHORITY_UNAVAILABLE")

    def test_invalid_status_payload_has_stable_safe_code(self):
        with self.assertRaises(GoldenPathActionError) as blocked:
            self.actions.status({})
        self.assertEqual(blocked.exception.code, "INVALID_PAYLOAD")

    def test_start_persists_starting_lease_before_workload_resume(self):
        original_prepare = self.runtime.prepare
        original_resume = self.runtime.resume

        def verify_then_resume(containment_id):
            lease = self.registry.get_lease("lease-golden-001")
            self.assertEqual(lease["state"], "STARTING")
            self.assertIn("lease-golden-001", self.state.snapshot()["leases"])
            return original_resume(containment_id)

        with (
            mock.patch.object(
                self.runtime, "prepare", wraps=original_prepare
            ) as prepare,
            mock.patch.object(
                self.runtime, "resume", side_effect=verify_then_resume
            ) as resume,
            mock.patch.object(
                self.runtime,
                "spawn",
                side_effect=AssertionError("start must not use eager spawn"),
            ),
        ):
            result = self.actions.start(self.start_payload())

        prepare.assert_called_once()
        resume.assert_called_once_with(result["containment_id"])
        self.assertEqual(result["state"], "ACTIVE")

    def test_start_spawns_contained_process_and_registers_active_fenced_lease(self):
        result = self.actions.start(self.start_payload())

        lease = self.registry.get_lease("lease-golden-001")
        self.assertEqual(result["lease_id"], "lease-golden-001")
        self.assertEqual(result["state"], "ACTIVE")
        self.assertEqual(lease["state"], "ACTIVE")
        self.assertEqual(lease["fence_generation"], 1)
        self.assertEqual(lease["resource_identity"]["pid"], result["pid"])
        self.assertTrue(
            lease["resource_identity"]["containment_id"].startswith("windows-job:")
        )
        self.assertTrue(
            self.runtime.observe(lease["resource_identity"]["containment_id"])["alive"]
        )
        self.assertNotIn("ownership_token", result)
        self.assertNotIn("ownership_token", repr(lease))


if __name__ == "__main__":
    unittest.main()
