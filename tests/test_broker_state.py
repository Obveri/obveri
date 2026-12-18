from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.broker_state import (
    BrokerAlreadyRunning,
    BrokerStateStore,
    BrokerStateUnavailable,
    protect_secret,
    unprotect_secret,
)


class BrokerStateTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.state_dir = Path(self.tempdir.name) / "state"

    @unittest.skipUnless(os.name == "nt", "DPAPI release tombstone")
    def test_release_tombstone_write_is_rollback_safe_and_persistent(self):
        with BrokerStateStore.open(self.state_dir, broker_epoch="epoch-one") as state:
            state.put_lease_control(
                "lease-1",
                ownership_token=b"x" * 32,
                fence_generation=1,
                containment_id="windows-job:owned",
                pid=123,
            )
            with (
                mock.patch.object(state, "_write", side_effect=OSError("injected")),
                self.assertRaises(OSError),
            ):
                state.mark_release_pending(
                    "lease-1",
                    receipt_digest="a" * 64,
                    receipt_path="C:/receipts/sha256-a.json",
                )
            self.assertEqual(
                state.get_lease_control("lease-1")["release_state"], "OWNED"
            )
            state.mark_release_pending(
                "lease-1",
                receipt_digest="a" * 64,
                receipt_path="C:/receipts/sha256-a.json",
            )

        with BrokerStateStore.open(
            self.state_dir, broker_epoch="epoch-two"
        ) as reopened:
            control = reopened.get_lease_control("lease-1")
            self.assertEqual(control["release_state"], "RELEASE_PENDING")
            self.assertEqual(control["receipt_digest"], "a" * 64)

    @unittest.skipUnless(os.name == "nt", "DPAPI lost authority state")
    def test_lost_authority_state_is_rollback_safe_persistent_and_irreversible(self):
        with BrokerStateStore.open(self.state_dir, broker_epoch="epoch-one") as state:
            state.put_lease_control(
                "lease-1",
                ownership_token=b"x" * 32,
                fence_generation=1,
                containment_id="windows-job:owned",
                pid=123,
            )
            with (
                mock.patch.object(state, "_write", side_effect=OSError("injected")),
                self.assertRaises(OSError),
            ):
                state.mark_authority_lost("lease-1")
            self.assertEqual(
                state.get_lease_control("lease-1")["release_state"], "OWNED"
            )
            state.mark_authority_lost("lease-1")
            state.mark_authority_lost("lease-1")
            with self.assertRaises(BrokerStateUnavailable):
                state.mark_release_pending("lease-1")

        with BrokerStateStore.open(
            self.state_dir, broker_epoch="epoch-two"
        ) as reopened:
            control = reopened.get_lease_control("lease-1")
            self.assertEqual(control["release_state"], "LOST")
            self.assertIsNone(control["receipt_digest"])
            self.assertIsNone(control["receipt_path"])

    def test_failed_request_completion_does_not_replay_uncommitted_success(self):
        with BrokerStateStore.open(
            self.state_dir, broker_epoch="epoch-one"
        ) as state:
            state.begin_request("request-0001", fingerprint="a" * 64)
            with (
                mock.patch.object(state, "_write", side_effect=OSError("injected")),
                self.assertRaises(OSError),
            ):
                state.finish_request(
                    "request-0001",
                    fingerprint="a" * 64,
                    response={"ok": True, "result": {"value": 1}},
                )
            self.assertEqual(
                state.request_record("request-0001"),
                {"fingerprint": "a" * 64, "status": "PENDING", "response": None},
            )

    def test_failed_direct_request_memory_does_not_keep_uncommitted_success(self):
        with BrokerStateStore.open(
            self.state_dir, broker_epoch="epoch-one"
        ) as state:
            with (
                mock.patch.object(state, "_write", side_effect=OSError("injected")),
                self.assertRaises(OSError),
            ):
                state.remember_request(
                    "request-0001",
                    fingerprint="a" * 64,
                    response={"ok": True, "result": {"value": 1}},
                )
            self.assertIsNone(state.request_record("request-0001"))

    def test_singleton_lock_blocks_second_broker_and_state_survives_reopen(self):
        with BrokerStateStore.open(self.state_dir, broker_epoch="epoch-one") as first:
            self.assertEqual(first.snapshot()["broker_epoch"], "epoch-one")
            first.remember_request(
                "request-0001",
                fingerprint="a" * 64,
                response={"ok": True, "result": {"lease_id": "lease-1"}},
            )
            with self.assertRaises(BrokerAlreadyRunning):
                BrokerStateStore.open(self.state_dir, broker_epoch="epoch-two")

        with BrokerStateStore.open(
            self.state_dir, broker_epoch="epoch-two"
        ) as reopened:
            snapshot = reopened.snapshot()
            self.assertEqual(snapshot["broker_epoch"], "epoch-two")
            self.assertEqual(
                snapshot["requests"]["request-0001"]["response"]["result"]["lease_id"],
                "lease-1",
            )

    def test_corrupt_state_fails_closed_without_replacement(self):
        self.state_dir.mkdir(parents=True)
        state_path = self.state_dir / "broker-state.json"
        state_path.write_text('{"format_version":1,"requests":', encoding="utf-8")
        original = state_path.read_bytes()

        with self.assertRaises(BrokerStateUnavailable):
            BrokerStateStore.open(self.state_dir, broker_epoch="epoch-new")

        self.assertEqual(state_path.read_bytes(), original)

    def test_duplicate_state_keys_fail_closed_without_replacement(self):
        self.state_dir.mkdir(parents=True)
        state_path = self.state_dir / "broker-state.json"
        state_path.write_text(
            '{"format_version":1,"broker_epoch":"epoch-old",'
            '"requests":{},"requests":{},"leases":{}}\n',
            encoding="utf-8",
        )
        original = state_path.read_bytes()

        with self.assertRaises(BrokerStateUnavailable):
            BrokerStateStore.open(self.state_dir, broker_epoch="epoch-new")

        self.assertEqual(state_path.read_bytes(), original)

    def test_persisted_lease_tokens_are_decrypted_and_length_checked_before_rewrite(self):
        document = {
            "format_version": 1,
            "broker_epoch": "epoch-old",
            "requests": {},
            "leases": {
                "lease-1": {
                    "ownership_token": "dpapi-v1:invalid-or-wrong-length",
                    "fence_generation": 1,
                    "containment_id": "windows-job:owned",
                    "pid": 123,
                }
            },
        }
        cases = [
            BrokerStateUnavailable("cannot decrypt"),
            b"short",
        ]
        for result in cases:
            with self.subTest(result=result), tempfile.TemporaryDirectory() as directory:
                state_dir = Path(directory)
                state_path = state_dir / "broker-state.json"
                state_path.write_text(json.dumps(document) + "\n", encoding="utf-8")
                original = state_path.read_bytes()
                if isinstance(result, BaseException):
                    unprotect = mock.patch(
                        "obveri.broker_state.unprotect_secret", side_effect=result
                    )
                else:
                    unprotect = mock.patch(
                        "obveri.broker_state.unprotect_secret", return_value=result
                    )
                with unprotect as called, self.assertRaises(BrokerStateUnavailable):
                    BrokerStateStore.open(state_dir, broker_epoch="epoch-new")
                called.assert_called_once_with(
                    document["leases"]["lease-1"]["ownership_token"],
                    purpose="obveri-lease:lease-1",
                )
                self.assertEqual(state_path.read_bytes(), original)

    @unittest.skipUnless(os.name == "nt", "Windows junction behavior")
    def test_state_directory_through_junction_is_rejected_before_lock_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            junction = root / "junction"
            target.mkdir()
            created = subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(junction), str(target)],
                check=False,
                capture_output=True,
                text=True,
            )
            if created.returncode != 0:
                self.skipTest("junction creation unavailable")
            with self.assertRaisesRegex(BrokerStateUnavailable, "reparse"):
                BrokerStateStore.open(
                    junction / "broker", broker_epoch="epoch-junction"
                )
            self.assertFalse((target / "broker").exists())

    def test_windows_secret_protection_is_purpose_bound_and_not_plaintext(self):
        if sys.platform != "win32":
            self.skipTest("DPAPI contract is Windows-specific")
        secret = bytes(range(32))

        protected = protect_secret(secret, purpose="lease:lease-1")

        self.assertIsInstance(protected, str)
        self.assertNotIn(secret.hex(), protected)
        self.assertEqual(unprotect_secret(protected, purpose="lease:lease-1"), secret)
        with self.assertRaises(BrokerStateUnavailable):
            unprotect_secret(protected, purpose="lease:lease-2")

    def test_unknown_state_fields_fail_closed(self):
        self.state_dir.mkdir(parents=True)
        state_path = self.state_dir / "broker-state.json"
        state_path.write_text(
            json.dumps(
                {
                    "format_version": 1,
                    "broker_epoch": "epoch-old",
                    "requests": {},
                    "leases": {},
                    "unexpected": True,
                }
            ),
            encoding="utf-8",
        )

        with self.assertRaises(BrokerStateUnavailable):
            BrokerStateStore.open(self.state_dir, broker_epoch="epoch-new")


if __name__ == "__main__":
    unittest.main()
