import hashlib
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from queue import Queue
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.registry import (
    InvalidTransition,
    LeaseValidationError,
    OwnershipError,
    Registry,
    RegistryUnavailable,
)

TOKEN = b"0123456789abcdef" * 2
OTHER_TOKEN = b"fedcba9876543210" * 2


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sample_lease(**changes):
    lease = {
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
        "command_digest": digest("python -m http.server"),
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [8799],
        "resource_identity": {
            "host_id": "host-001",
            "boot_id": "boot-001",
            "pid": 4242,
            "process_start_time": "2026-11-09T00:00:00Z",
            "executable_path": "C:/Python/python.exe",
            "containment_id": "observe-only:4242",
            "observed_ports": [8799],
        },
        "fence_generation": 1,
        "created_at": "2026-11-09T00:00:00Z",
        "updated_at": "2026-11-09T00:00:00Z",
        "expires_at": None,
    }
    lease.update(changes)
    return lease


class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = Registry.open(Path(self.tmp.name) / "resources.db")

    def tearDown(self):
        self.registry.close()
        self.tmp.cleanup()

    def register(self, **changes):
        return self.registry.register_lease(
            sample_lease(**changes), ownership_token=TOKEN
        )

    def transition(self, to_state: str, *, reason: str = "authorized transition"):
        return self.registry.transition(
            "lease-001",
            to_state,
            reason=reason,
            expected_generation=1,
            ownership_token=TOKEN,
        )

    def test_registration_and_fenced_transitions_are_audited_atomically(self):
        created = self.register()
        self.assertEqual(created["state"], "REQUESTED")

        with self.assertRaises(InvalidTransition):
            self.transition("ACTIVE", reason="skip gates")
        self.assertEqual(self.registry.get_lease("lease-001")["state"], "REQUESTED")

        for state in ("PREPARING", "STARTING", "ACTIVE"):
            self.transition(state, reason=f"enter {state}")

        self.assertEqual(self.registry.get_lease("lease-001")["state"], "ACTIVE")
        events = self.registry.list_audit_events("lease-001")
        self.assertEqual(
            [event["event_type"] for event in events],
            [
                "lease.registered",
                "lease.transitioned",
                "lease.transitioned",
                "lease.transitioned",
            ],
        )
        self.assertEqual(
            [event["payload"].get("fence_generation") for event in events[1:]],
            [1, 1, 1],
        )
        self.assertTrue(self.registry.verify_audit_chain())

    def test_owned_registration_persists_only_private_domain_bound_hash(self):
        created = self.register()

        self.assertNotIn("ownership_token", created)
        self.assertNotIn("token_hash", created)
        ownership = self.registry.connection.execute(
            "SELECT fence_generation, token_hash FROM lease_ownership WHERE lease_id = ?",
            ("lease-001",),
        ).fetchone()
        self.assertEqual(ownership[0], 1)
        self.assertIsInstance(ownership[1], bytes)
        self.assertEqual(len(ownership[1]), 32)
        self.assertNotEqual(ownership[1], hashlib.sha256(TOKEN).digest())
        events = self.registry.list_audit_events("lease-001")
        for event in events:
            self.assertNotIn("previous_hash", event)
            self.assertNotIn("event_hash", event)
            self.assertNotIn("ownership_projection_digest", event["payload"])
        public_payload = repr(
            {
                "lease": self.registry.get_lease("lease-001"),
                "leases": self.registry.list_leases(),
                "audit": events,
            }
        )
        self.assertNotIn(TOKEN.decode("ascii"), public_payload)
        self.assertNotIn(TOKEN.hex(), public_payload)
        self.assertNotIn(ownership[1].hex(), public_payload)
        self.assertNotIn(TOKEN, self.registry.path.read_bytes())

    def test_missing_transition_credentials_are_not_a_supported_signature(self):
        self.register()
        before_events = self.registry.list_audit_events("lease-001")

        with self.assertRaises(TypeError):
            self.registry.transition("lease-001", "PREPARING", reason="bypass")

        self.assertEqual(self.registry.get_lease("lease-001")["state"], "REQUESTED")
        self.assertEqual(self.registry.list_audit_events("lease-001"), before_events)

    def test_fenced_transition_rejects_all_bad_authority_uniformly(self):
        self.register()
        before_lease = self.registry.get_lease("lease-001")
        before_events = self.registry.list_audit_events("lease-001")
        attempts = (
            (0, TOKEN),
            (-1, TOKEN),
            (2, TOKEN),
            (1 << 63, TOKEN),
            (True, TOKEN),
            ("1", TOKEN),
            (1, OTHER_TOKEN),
            (1, b"short"),
            (1, b"x" * 33),
            (1, "0123456789abcdef" * 2),
        )
        for generation, token in attempts:
            with self.subTest(generation=generation, token_type=type(token).__name__):
                with self.assertRaisesRegex(OwnershipError, "^FENCED$"):
                    self.registry.transition(
                        "lease-001",
                        "PREPARING",
                        reason="must not commit",
                        expected_generation=generation,
                        ownership_token=token,
                    )
                self.assertEqual(self.registry.get_lease("lease-001"), before_lease)
                self.assertEqual(
                    self.registry.list_audit_events("lease-001"), before_events
                )

    def test_two_connections_cannot_both_commit_same_source_state_transition(self):
        self.register()
        barrier = threading.Barrier(2)
        results: Queue[str] = Queue()

        def worker() -> None:
            with Registry.open(self.registry.path) as competing:
                barrier.wait(timeout=5)
                try:
                    competing.transition(
                        "lease-001",
                        "PREPARING",
                        reason="concurrent transition",
                        expected_generation=1,
                        ownership_token=TOKEN,
                    )
                except InvalidTransition:
                    results.put("invalid-transition")
                except Exception as exc:  # pragma: no cover - asserted below
                    results.put(f"unexpected:{type(exc).__name__}:{exc}")
                else:
                    results.put("committed")

        workers = [threading.Thread(target=worker) for _ in range(2)]
        for worker_thread in workers:
            worker_thread.start()
        for worker_thread in workers:
            worker_thread.join(timeout=10)
            self.assertFalse(worker_thread.is_alive(), "concurrent worker hung")

        self.assertEqual(
            sorted(results.get_nowait() for _ in range(2)),
            ["committed", "invalid-transition"],
        )
        events = self.registry.list_audit_events("lease-001")
        self.assertEqual(
            [event["event_type"] for event in events].count("lease.transitioned"),
            1,
        )
        self.assertEqual(self.registry.get_lease("lease-001")["state"], "PREPARING")

    def test_owned_transition_audit_requires_generation_evidence(self):
        self.register()
        self.transition("PREPARING")
        row = self.registry.connection.execute(
            "SELECT * FROM audit_events WHERE event_type = 'lease.transitioned'"
        ).fetchone()
        payload = json.loads(row["payload_json"])
        payload.pop("fence_generation")
        payload_json = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        event_hash = hashlib.sha256(
            "\n".join(
                (
                    row["previous_hash"],
                    row["occurred_at"],
                    row["lease_id"],
                    row["event_type"],
                    payload_json,
                )
            ).encode("utf-8")
        ).hexdigest()
        self.registry.connection.execute(
            """UPDATE audit_events
               SET payload_json = ?, event_hash = ?
               WHERE sequence = ?""",
            (payload_json, event_hash, row["sequence"]),
        )
        self.registry.connection.execute(
            "UPDATE metadata SET value = ? WHERE key = 'audit_head'", (event_hash,)
        )
        self.registry.connection.commit()

        with self.assertRaisesRegex(RegistryUnavailable, "fencing evidence"):
            self.registry.verify_audit_chain()

    def test_transition_audit_failure_rolls_back_lease_and_audit(self):
        self.register()
        before_lease = self.registry.get_lease("lease-001")
        before_events = self.registry.list_audit_events("lease-001")
        with mock.patch.object(
            self.registry,
            "_append_audit",
            side_effect=sqlite3.DatabaseError("forced audit failure"),
        ):
            with self.assertRaises(sqlite3.DatabaseError):
                self.transition("PREPARING")

        self.assertEqual(self.registry.get_lease("lease-001"), before_lease)
        self.assertEqual(self.registry.list_audit_events("lease-001"), before_events)

    def test_transition_commit_failure_rolls_back_and_allows_recovery(self):
        class FailOnceCommitConnection(sqlite3.Connection):
            fail_next_commit = False

            def commit(self):
                if self.fail_next_commit:
                    self.fail_next_commit = False
                    raise sqlite3.OperationalError("forced commit failure")
                return super().commit()

        self.register()
        database = self.registry.path
        self.registry.close()
        connection = sqlite3.connect(database, factory=FailOnceCommitConnection)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA synchronous = FULL")
        self.registry = Registry(database, connection)

        before_lease = self.registry.get_lease("lease-001")
        before_events = self.registry.list_audit_events("lease-001")
        before_ownership = tuple(
            self.registry.connection.execute(
                """SELECT lease_id, fence_generation, token_hash
                   FROM lease_ownership WHERE lease_id = 'lease-001'"""
            ).fetchone()
        )
        connection.fail_next_commit = True

        with self.assertRaisesRegex(sqlite3.OperationalError, "forced commit failure"):
            self.transition("PREPARING")

        self.assertFalse(connection.in_transaction)
        self.assertFalse(self.registry._write_authorized)
        self.assertEqual(self.registry.get_lease("lease-001"), before_lease)
        self.assertEqual(self.registry.list_audit_events("lease-001"), before_events)
        after_ownership = tuple(
            connection.execute(
                """SELECT lease_id, fence_generation, token_hash
                   FROM lease_ownership WHERE lease_id = 'lease-001'"""
            ).fetchone()
        )
        self.assertEqual(after_ownership, before_ownership)

        recovered = self.transition("PREPARING")
        self.assertEqual(recovered["state"], "PREPARING")
        self.assertFalse(connection.in_transaction)

    def test_tampered_audit_chain_blocks_trust(self):
        self.register()
        self.registry.connection.execute(
            "UPDATE audit_events SET payload_json = '{}' WHERE sequence = 1"
        )
        self.registry.connection.commit()

        with self.assertRaisesRegex(RegistryUnavailable, "audit chain"):
            self.registry.verify_audit_chain()

    def test_malformed_audit_storage_type_fails_closed(self):
        self.register()
        self.registry.connection.execute(
            "UPDATE audit_events SET payload_json = ? WHERE sequence = 1",
            (sqlite3.Binary(b"\xff"),),
        )
        self.registry.connection.commit()

        with self.assertRaisesRegex(RegistryUnavailable, "audit chain|storage type"):
            self.registry.list_audit_events()

    def test_registration_requires_requested_generation_one_and_exact_token(self):
        invalid_cases = (
            (sample_lease(state="ACTIVE"), TOKEN, "REQUESTED"),
            (sample_lease(fence_generation=2), TOKEN, "fence_generation 1"),
        )
        for lease, token, message in invalid_cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(LeaseValidationError, message):
                    self.registry.register_lease(lease, ownership_token=token)

        for token in (b"short", b"x" * 33, "0123456789abcdef" * 2):
            with self.subTest(token_type=type(token).__name__, length=len(token)):
                with self.assertRaisesRegex(OwnershipError, "^FENCED$"):
                    self.registry.register_lease(sample_lease(), ownership_token=token)

        self.assertEqual(
            self.registry.connection.execute("SELECT COUNT(*) FROM leases").fetchone()[
                0
            ],
            0,
        )
        self.assertEqual(
            self.registry.connection.execute(
                "SELECT COUNT(*) FROM lease_ownership"
            ).fetchone()[0],
            0,
        )

    def test_registration_requires_ownership_token_keyword(self):
        with self.assertRaises(TypeError):
            self.registry.register_lease(sample_lease())

    def test_transition_requires_a_nonempty_reason(self):
        self.register()
        with self.assertRaisesRegex(InvalidTransition, "reason"):
            self.transition("PREPARING", reason="  ")
        self.assertEqual(self.registry.get_lease("lease-001")["state"], "REQUESTED")

    def test_plaintext_secret_and_unknown_fields_are_rejected(self):
        lease = sample_lease(ownership_token="do-not-store-me")
        with self.assertRaises(LeaseValidationError):
            self.registry.register_lease(lease, ownership_token=TOKEN)

        self.assertEqual(
            self.registry.connection.execute("SELECT COUNT(*) FROM leases").fetchone()[
                0
            ],
            0,
        )


if __name__ == "__main__":
    unittest.main()
