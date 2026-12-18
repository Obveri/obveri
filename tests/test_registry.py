import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.registry import (
    TERMINAL_STATES,
    LeaseValidationError,
    OwnershipError,
    Registry,
    RegistryUnavailable,
)

TOKEN = bytes(range(32))


class FailingSnapshotCleanupConnection(sqlite3.Connection):
    commit_error = None
    fail_rollback = False
    close_called = False

    def commit(self):
        if self.commit_error is not None:
            error = self.commit_error
            self.commit_error = None
            raise error
        return super().commit()

    def rollback(self):
        if self.fail_rollback:
            raise sqlite3.OperationalError("forced rollback failure")
        return super().rollback()

    def close(self):
        self.close_called = True
        return super().close()


def sample_lease() -> dict:
    digest = hashlib.sha256(b"registry-test").hexdigest()
    now = "2026-11-09T00:00:00Z"
    return {
        "schema_version": 1,
        "lease_id": "lease-001",
        "state": "REQUESTED",
        "project_path": "C:/work/obveri",
        "worktree_path": "C:/work/obveri",
        "owner_actor_id": "actor-001",
        "owner_session_id": "session-001",
        "candidate_digest": digest,
        "resource_type": "process",
        "adapter": "local-process-v1",
        "assurance_level": "revision_bound",
        "command_digest": digest,
        "risk_class": "low",
        "cleanup_policy": "observe_only",
        "declared_ports": [],
        "resource_identity": {
            "host_id": "host-001",
            "boot_id": "boot-001",
            "pid": 1234,
            "process_start_time": now,
            "containment_id": "observe-only-1234",
            "observed_ports": [],
        },
        "fence_generation": 1,
        "created_at": now,
        "updated_at": now,
        "expires_at": None,
    }


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _enable_test_only_direct_tamper(connection: sqlite3.Connection) -> None:
    connection.create_function("obveri_write_authorized", 0, lambda: 1)


def _create_phase0_registry(path: Path) -> dict[str, dict]:
    initialized = Registry.open(path)
    initialized.close()
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys = OFF")
    connection.execute("DROP TABLE lease_ownership")
    for trigger_name in (
        "leases_insert_guard",
        "leases_update_guard",
        "leases_delete_guard",
        "observations_insert_guard",
    ):
        connection.execute(f'DROP TRIGGER "{trigger_name}"')
    connection.execute("UPDATE metadata SET value = '1' WHERE key = 'schema_version'")
    connection.execute("PRAGMA user_version = 0")

    leases: dict[str, dict] = {}
    previous_hash = "0" * 64
    count = 0

    def append_event(lease_id: str, event_type: str, payload: dict) -> None:
        nonlocal previous_hash, count
        occurred_at = "2026-11-09T00:00:00Z"
        payload_json = _canonical(payload)
        event_hash = hashlib.sha256(
            "\n".join(
                (previous_hash, occurred_at, lease_id, event_type, payload_json)
            ).encode("utf-8")
        ).hexdigest()
        connection.execute(
            """INSERT INTO audit_events(
                   occurred_at, lease_id, event_type, payload_json, previous_hash, event_hash
               ) VALUES (?, ?, ?, ?, ?, ?)""",
            (
                occurred_at,
                lease_id,
                event_type,
                payload_json,
                previous_hash,
                event_hash,
            ),
        )
        previous_hash = event_hash
        count += 1

    for lease_id, transitions in {
        "legacy-active": ("PREPARING", "STARTING", "ACTIVE"),
        "legacy-terminal": ("ABANDONED",),
    }.items():
        lease = sample_lease()
        lease["lease_id"] = lease_id
        lease["state"] = "REQUESTED"
        connection.execute(
            """INSERT INTO leases(
                   lease_id, schema_version, state, project_path, worktree_path,
                   owner_actor_id, owner_session_id, candidate_digest, resource_type,
                   adapter, assurance_level, command_digest, risk_class, cleanup_policy,
                   declared_ports_json, resource_identity_json, fence_generation,
                   created_at, updated_at, expires_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                lease["lease_id"],
                lease["schema_version"],
                lease["state"],
                lease["project_path"],
                lease["worktree_path"],
                lease["owner_actor_id"],
                lease["owner_session_id"],
                lease["candidate_digest"],
                lease["resource_type"],
                lease["adapter"],
                lease["assurance_level"],
                lease["command_digest"],
                lease["risk_class"],
                lease["cleanup_policy"],
                _canonical(lease["declared_ports"]),
                _canonical(lease["resource_identity"]),
                lease["fence_generation"],
                lease["created_at"],
                lease["updated_at"],
                lease["expires_at"],
            ),
        )
        lease_digest = hashlib.sha256(_canonical(lease).encode("utf-8")).hexdigest()
        append_event(
            lease_id,
            "lease.registered",
            {"lease": lease, "lease_digest": lease_digest},
        )
        for to_state in transitions:
            from_state = lease["state"]
            lease["state"] = to_state
            connection.execute(
                "UPDATE leases SET state = ? WHERE lease_id = ?", (to_state, lease_id)
            )
            append_event(
                lease_id,
                "lease.transitioned",
                {
                    "from_state": from_state,
                    "to_state": to_state,
                    "reason": "phase0 fixture",
                    "lease_digest": hashlib.sha256(
                        _canonical(lease).encode("utf-8")
                    ).hexdigest(),
                },
            )
        leases[lease_id] = lease.copy()

    observed_identity = leases["legacy-active"]["resource_identity"]
    identity_json = _canonical(observed_identity)
    observation_digest = hashlib.sha256(identity_json.encode("utf-8")).hexdigest()
    observed_at = "2026-11-09T00:00:01Z"
    observation_projection_digest = hashlib.sha256(
        _canonical(
            {
                "lease_id": "legacy-active",
                "observed_at": observed_at,
                "classification": "MATCH",
                "identity": observed_identity,
                "observation_digest": observation_digest,
            }
        ).encode("utf-8")
    ).hexdigest()
    connection.execute(
        """INSERT INTO observations(
               observation_id, lease_id, observed_at, classification,
               identity_json, observation_digest
           ) VALUES (?, ?, ?, ?, ?, ?)""",
        (1, "legacy-active", observed_at, "MATCH", identity_json, observation_digest),
    )
    append_event(
        "legacy-active",
        "resource.reconciled",
        {
            "classification": "MATCH",
            "from_state": "ACTIVE",
            "to_state": "ACTIVE",
            "observation_digest": observation_digest,
            "observation_projection_digest": observation_projection_digest,
            "lease_digest": hashlib.sha256(
                _canonical(leases["legacy-active"]).encode("utf-8")
            ).hexdigest(),
        },
    )

    connection.execute(
        "UPDATE metadata SET value = ? WHERE key = 'audit_head'", (previous_hash,)
    )
    connection.execute(
        "UPDATE metadata SET value = ? WHERE key = 'audit_count'", (str(count),)
    )
    connection.commit()
    connection.close()
    return leases


class RegistryInitializationTests(unittest.TestCase):
    def test_concurrent_registration_atomically_admits_one_worktree_lease(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "registry.db"
            Registry.open(path).close()
            barrier = threading.Barrier(2)
            results: list[str] = []
            result_lock = threading.Lock()

            def attempt(index: int) -> None:
                lease = sample_lease()
                lease["lease_id"] = f"lease-race-{index}"
                lease["owner_actor_id"] = f"actor-race-{index}"
                lease["owner_session_id"] = f"session-race-{index}"
                lease["resource_identity"] = {
                    **lease["resource_identity"],
                    "pid": 2000 + index,
                    "containment_id": f"race-{index}",
                }
                with Registry.open(path) as registry:
                    barrier.wait()
                    try:
                        registry.register_lease(lease, ownership_token=TOKEN)
                    except LeaseValidationError:
                        outcome = "blocked"
                    else:
                        outcome = "admitted"
                with result_lock:
                    results.append(outcome)

            threads = [
                threading.Thread(target=attempt, args=(index,)) for index in range(2)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)

            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertCountEqual(results, ["admitted", "blocked"])
            with Registry.open(path) as registry:
                unresolved = [
                    lease
                    for lease in registry.list_leases()
                    if lease["state"] not in TERMINAL_STATES
                ]
            self.assertEqual(len(unresolved), 1)

    def test_registration_atomically_rejects_candidate_and_port_conflicts(self):
        cases = (
            (
                "candidate",
                {"worktree_path": "C:/work/obveri-other"},
                {
                    "worktree_path": "C:/work/obveri-second",
                    "candidate_digest": hashlib.sha256(b"other").hexdigest(),
                },
                "CANDIDATE_CONFLICT",
            ),
            (
                "port",
                {"declared_ports": [43123]},
                {
                    "project_path": "C:/work/other",
                    "worktree_path": "C:/work/other",
                    "declared_ports": [43123],
                },
                "LEASE_PORT_CONFLICT",
            ),
        )
        for name, first_changes, second_changes, code in cases:
            with (
                self.subTest(name=name),
                tempfile.TemporaryDirectory() as tmp,
                Registry.open(Path(tmp) / "registry.db") as registry,
            ):
                first = sample_lease()
                first.update(first_changes)
                registry.register_lease(first, ownership_token=TOKEN)
                second = sample_lease()
                second["lease_id"] = "lease-002"
                second["resource_identity"] = {
                    **second["resource_identity"],
                    "pid": 2234,
                    "containment_id": "observe-only-2234",
                }
                second.update(second_changes)
                with self.assertRaisesRegex(LeaseValidationError, code):
                    registry.register_lease(second, ownership_token=TOKEN)

    def test_new_local_registry_initializes_operational_schema_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "resources.db"

            registry = Registry.open(db)
            try:
                self.assertEqual(registry.schema_version, 2)
                row = registry.connection.execute(
                    "SELECT value FROM metadata WHERE key = 'schema_version'"
                ).fetchone()
                self.assertEqual(row[0], "2")
                self.assertEqual(
                    registry.connection.execute("PRAGMA user_version").fetchone()[0], 2
                )
                tables = {
                    row[0]
                    for row in registry.connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                }
                self.assertTrue(
                    {
                        "leases",
                        "lease_ownership",
                        "observations",
                        "audit_events",
                    }.issubset(tables)
                )
                ownership_sql = registry.connection.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'lease_ownership'"
                ).fetchone()[0]
                self.assertIn("REFERENCES leases(lease_id)", ownership_sql)
                self.assertIn("typeof(token_hash) = 'blob'", ownership_sql)
                self.assertIn("length(token_hash) = 32", ownership_sql)
            finally:
                registry.close()

    def test_valid_phase0_registry_migrates_atomically_to_schema_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "resources.db"
            expected_leases = _create_phase0_registry(db)

            registry = Registry.open(db)
            try:
                self.assertEqual(registry.schema_version, 2)
                self.assertEqual(
                    registry.connection.execute("PRAGMA user_version").fetchone()[0], 2
                )
                self.assertEqual(
                    {lease["lease_id"]: lease for lease in registry.list_leases()},
                    expected_leases,
                )
                self.assertEqual(
                    registry.list_observations("legacy-active"),
                    [
                        {
                            "observation_id": 1,
                            "lease_id": "legacy-active",
                            "observed_at": "2026-11-09T00:00:01Z",
                            "classification": "MATCH",
                            "observation_digest": hashlib.sha256(
                                _canonical(
                                    expected_leases["legacy-active"][
                                        "resource_identity"
                                    ]
                                ).encode("utf-8")
                            ).hexdigest(),
                            "identity": expected_leases["legacy-active"][
                                "resource_identity"
                            ],
                        }
                    ],
                )
                ownership_rows = list(
                    registry.connection.execute(
                        "SELECT lease_id, fence_generation, token_hash FROM lease_ownership ORDER BY lease_id"
                    )
                )
                self.assertEqual(len(ownership_rows), 2)
                self.assertEqual(
                    {row[0] for row in ownership_rows}, set(expected_leases)
                )
                self.assertTrue(all(row[1] == 1 for row in ownership_rows))
                self.assertTrue(
                    all(isinstance(row[2], bytes) for row in ownership_rows)
                )
                self.assertTrue(all(len(row[2]) == 32 for row in ownership_rows))
                self.assertNotEqual(ownership_rows[0][2], ownership_rows[1][2])
                migration_events = [
                    event
                    for event in registry.list_audit_events()
                    if event["event_type"] == "lease.ownership_migrated"
                ]
                self.assertEqual(len(migration_events), 2)
                self.assertNotIn("token_hash", repr(migration_events))
            finally:
                registry.close()

    def test_resource_lease_schema_is_versioned_and_fail_closed(self):
        schema_path = ROOT / "schemas" / "resource-lease.v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))

        self.assertEqual(
            schema["$id"], "https://obveri.dev/schemas/resource-lease.v1.schema.json"
        )
        self.assertEqual(schema["properties"]["schema_version"]["const"], 1)
        self.assertFalse(schema["additionalProperties"])
        required = set(schema["required"])
        self.assertTrue(
            {
                "lease_id",
                "state",
                "project_path",
                "owner_session_id",
                "candidate_digest",
                "resource_identity",
            }.issubset(required)
        )
        self.assertIn("QUARANTINED", schema["properties"]["state"]["enum"])
        serialized = json.dumps(schema).lower()
        self.assertNotIn('"ownership_token"', serialized)
        self.assertNotIn('"environment"', serialized)

    def test_unc_registry_path_is_rejected_before_filesystem_access(self):
        with self.assertRaisesRegex(RegistryUnavailable, "local filesystem"):
            Registry.open(r"\\server\share\obveri\resources.db")

    @unittest.skipUnless(os.name == "nt", "Windows junction behavior")
    def test_registry_path_through_junction_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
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
                self.skipTest(
                    f"junction creation unavailable: {created.stderr.strip()}"
                )
            with self.assertRaisesRegex(RegistryUnavailable, "reparse-point"):
                Registry.open(junction / "resources.db")

    def test_tampered_audit_chain_blocks_registry_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "resources.db"
            registry = Registry.open(db)
            try:
                now = "2026-11-09T00:00:00Z"
                registry.connection.execute(
                    """INSERT INTO audit_events(
                           occurred_at, lease_id, event_type, payload_json, previous_hash, event_hash
                       ) VALUES (?, NULL, 'tampered', '{}', ?, ?)""",
                    (now, "0" * 64, "f" * 64),
                )
                registry.connection.commit()
            finally:
                registry.close()

            with self.assertRaisesRegex(RegistryUnavailable, "audit chain"):
                Registry.open(db)

    def test_malformed_sqlite_storage_classes_fail_closed_uniformly(self):
        cases = (
            (
                "schema version noncanonical real text",
                "UPDATE metadata SET value = 2.0 WHERE key = 'schema_version'",
                (),
            ),
            (
                "audit count blob",
                "UPDATE metadata SET value = CAST('1' AS BLOB) WHERE key = 'audit_count'",
                (),
            ),
            (
                "lease resource identity blob",
                "UPDATE leases SET resource_identity_json = CAST(resource_identity_json AS BLOB)",
                (),
            ),
            (
                "audit payload blob",
                "UPDATE audit_events SET payload_json = CAST(payload_json AS BLOB)",
                (),
            ),
            (
                "ownership hash text",
                "UPDATE lease_ownership SET token_hash = ?",
                ("x" * 32,),
            ),
        )
        for name, statement, parameters in cases:
            with (
                self.subTest(name=name),
                tempfile.TemporaryDirectory() as temp_directory,
            ):
                path = Path(temp_directory) / "registry.db"
                with Registry.open(path) as registry:
                    registry.register_lease(sample_lease(), ownership_token=TOKEN)
                connection = sqlite3.connect(path)
                try:
                    _enable_test_only_direct_tamper(connection)
                    connection.execute("PRAGMA ignore_check_constraints = ON")
                    connection.execute(statement, parameters)
                    connection.commit()
                finally:
                    connection.close()

                opened = None
                try:
                    with self.assertRaises(RegistryUnavailable):
                        opened = Registry.open(path)
                finally:
                    if opened is not None:
                        opened.close()

        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                _enable_test_only_direct_tamper(registry.connection)
                registry.connection.execute(
                    """INSERT INTO observations(
                           lease_id, observed_at, classification,
                           identity_json, observation_digest
                       ) VALUES (?, ?, ?, ?, ?)""",
                    (
                        "lease-001",
                        "2026-11-10T00:00:00Z",
                        "MATCH",
                        sqlite3.Binary(b"{}"),
                        hashlib.sha256(b"{}").hexdigest(),
                    ),
                )
                registry.connection.commit()
                with self.assertRaises(RegistryUnavailable):
                    registry.verify_audit_chain()

    def test_verified_snapshot_rolls_back_when_verification_is_interrupted(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                with mock.patch.object(
                    registry, "verify_audit_chain", side_effect=KeyboardInterrupt
                ):
                    with self.assertRaises(KeyboardInterrupt):
                        with registry.verified_snapshot():
                            pass
                self.assertFalse(registry.connection.in_transaction)
                self.assertTrue(registry.verify_audit_chain())

    def test_verified_snapshot_rolls_back_when_read_body_is_interrupted(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                with self.assertRaises(KeyboardInterrupt):
                    with registry.verified_snapshot():
                        raise KeyboardInterrupt
                self.assertFalse(registry.connection.in_transaction)
                self.assertTrue(registry.verify_audit_chain())

    def test_verified_snapshot_closes_connection_if_interrupt_rollback_fails(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            Registry.open(path).close()
            connection = sqlite3.connect(path, factory=FailingSnapshotCleanupConnection)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
            registry = Registry(path, connection)
            original = KeyboardInterrupt()
            connection.fail_rollback = True
            try:
                with self.assertRaises(KeyboardInterrupt) as raised:
                    with registry.verified_snapshot():
                        raise original
                self.assertIs(raised.exception, original)
                self.assertTrue(connection.close_called)
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            finally:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass

    def test_verified_snapshot_closes_connection_if_commit_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            Registry.open(path).close()
            connection = sqlite3.connect(path, factory=FailingSnapshotCleanupConnection)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
            registry = Registry(path, connection)
            original = sqlite3.OperationalError("forced snapshot commit failure")
            connection.commit_error = original
            connection.fail_rollback = True
            try:
                with self.assertRaises(sqlite3.OperationalError) as raised:
                    with registry.verified_snapshot():
                        pass
                self.assertIs(raised.exception, original)
                self.assertTrue(connection.close_called)
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            finally:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass

    def test_open_closes_connection_when_final_verification_is_interrupted(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            connection = sqlite3.connect(path)
            with (
                mock.patch(
                    "obveri.registry.sqlite3.connect", return_value=connection
                ),
                mock.patch.object(
                    Registry, "verify_audit_chain", side_effect=KeyboardInterrupt
                ),
                self.assertRaises(KeyboardInterrupt),
            ):
                Registry.open(path)
            try:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")
            finally:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass

    def test_schema_change_after_initial_attestation_blocks_registry_open(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            Registry.open(path).close()
            original_verify_existing = Registry._verify_existing
            tampered = False

            def verify_then_drop_guard(connection):
                nonlocal tampered
                version = original_verify_existing(connection)
                if not tampered:
                    tampered = True
                    attacker = sqlite3.connect(path)
                    try:
                        attacker.execute("DROP TRIGGER leases_update_guard")
                        attacker.commit()
                    finally:
                        attacker.close()
                return version

            opened = None
            try:
                with mock.patch.object(
                    Registry,
                    "_verify_existing",
                    side_effect=verify_then_drop_guard,
                ):
                    with self.assertRaisesRegex(RegistryUnavailable, "schema mismatch"):
                        opened = Registry.open(path)
            finally:
                if opened is not None:
                    opened.close()

    def test_mid_session_schema_tamper_blocks_verified_read_and_mutation(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                before_audit_count = registry.connection.execute(
                    "SELECT COUNT(*) FROM audit_events"
                ).fetchone()[0]
                attacker = sqlite3.connect(path)
                try:
                    attacker.execute("DROP TRIGGER leases_update_guard")
                    attacker.commit()
                finally:
                    attacker.close()

                with self.assertRaisesRegex(RegistryUnavailable, "schema mismatch"):
                    registry.get_lease("lease-001")
                with self.assertRaisesRegex(RegistryUnavailable, "schema mismatch"):
                    registry.transition(
                        "lease-001",
                        "PREPARING",
                        reason="must fail",
                        expected_generation=1,
                        ownership_token=TOKEN,
                    )

                row = registry.connection.execute(
                    "SELECT state FROM leases WHERE lease_id = 'lease-001'"
                ).fetchone()
                after_audit_count = registry.connection.execute(
                    "SELECT COUNT(*) FROM audit_events"
                ).fetchone()[0]
                self.assertEqual(row[0], "REQUESTED")
                self.assertEqual(after_audit_count, before_audit_count)
                self.assertFalse(registry.connection.in_transaction)

    def test_initially_absent_database_race_requires_final_audit_verification(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            original_initialize = Registry._initialize

            def initialize_then_corrupt(connection):
                original_initialize(connection)
                connection.execute(
                    """INSERT INTO audit_events(
                           occurred_at, lease_id, event_type, payload_json,
                           previous_hash, event_hash
                       ) VALUES(?, NULL, ?, ?, ?, ?)""",
                    (
                        "2026-11-10T00:00:00Z",
                        "race.corrupted",
                        "{}",
                        "0" * 64,
                        "f" * 64,
                    ),
                )
                connection.execute(
                    "UPDATE metadata SET value = '1' WHERE key = 'audit_count'"
                )
                connection.execute(
                    "UPDATE metadata SET value = ? WHERE key = 'audit_head'",
                    ("f" * 64,),
                )
                connection.commit()

            opened = None
            try:
                with mock.patch.object(
                    Registry, "_initialize", side_effect=initialize_then_corrupt
                ):
                    with self.assertRaisesRegex(RegistryUnavailable, "audit chain"):
                        opened = Registry.open(path)
            finally:
                if opened is not None:
                    opened.close()

    def test_fresh_initialization_failure_rolls_back_all_schema_objects(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with mock.patch(
                "obveri.registry._install_write_guards",
                side_effect=sqlite3.OperationalError("injected init failure"),
            ):
                with self.assertRaises(RegistryUnavailable):
                    Registry.open(path)

            connection = sqlite3.connect(path)
            try:
                objects = list(
                    connection.execute(
                        """SELECT type, name FROM sqlite_master
                           WHERE name NOT LIKE 'sqlite_%'"""
                    )
                )
                self.assertEqual(objects, [])
                self.assertEqual(
                    connection.execute("PRAGMA user_version").fetchone()[0], 0
                )
            finally:
                connection.close()

            with Registry.open(path) as retry:
                self.assertEqual(retry.schema_version, 2)
                self.assertTrue(retry.verify_audit_chain())

    def test_stale_empty_initialization_decision_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            first_connection = sqlite3.connect(path)
            second_connection = sqlite3.connect(path)
            try:
                self.assertEqual(
                    first_connection.execute(
                        "SELECT COUNT(*) FROM sqlite_master"
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(
                    second_connection.execute(
                        "SELECT COUNT(*) FROM sqlite_master"
                    ).fetchone()[0],
                    0,
                )
                Registry._initialize(first_connection)
                Registry._initialize(second_connection)
                self.assertEqual(Registry._verify_existing(first_connection), 2)
                self.assertEqual(Registry._verify_existing(second_connection), 2)
            finally:
                first_connection.close()
                second_connection.close()

    def test_v2_schema_with_missing_constraints_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
            connection = sqlite3.connect(path)
            try:
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.execute(
                    """CREATE TABLE replacement_ownership(
                           lease_id TEXT PRIMARY KEY,
                           fence_generation,
                           token_hash
                       )"""
                )
                connection.execute(
                    """INSERT INTO replacement_ownership
                       SELECT lease_id, fence_generation, token_hash
                       FROM lease_ownership"""
                )
                connection.execute("DROP TABLE lease_ownership")
                connection.execute(
                    "ALTER TABLE replacement_ownership RENAME TO lease_ownership"
                )
                connection.commit()
            finally:
                connection.close()

            opened = None
            try:
                with self.assertRaisesRegex(RegistryUnavailable, "schema"):
                    opened = Registry.open(path)
            finally:
                if opened is not None:
                    opened.close()

    def test_corrupt_existing_registry_fails_closed_without_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "resources.db"
            original = b"not-a-sqlite-database"
            db.write_bytes(original)

            with self.assertRaisesRegex(RegistryUnavailable, "cannot be trusted"):
                Registry.open(db)

            self.assertEqual(db.read_bytes(), original)

    def test_audit_tail_deletion_blocks_registry_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            registry = Registry.open(db)
            registry.register_lease(sample_lease(), ownership_token=TOKEN)
            registry.transition(
                "lease-001",
                "PREPARING",
                reason="test",
                expected_generation=1,
                ownership_token=TOKEN,
            )
            registry.close()

            connection = sqlite3.connect(db)
            connection.execute(
                "DELETE FROM audit_events WHERE sequence = (SELECT MAX(sequence) FROM audit_events)"
            )
            connection.commit()
            connection.close()

            reopened = None
            try:
                reopened = Registry.open(db)
            except RegistryUnavailable as exc:
                self.assertRegex(str(exc), "audit chain")
            else:
                self.fail("tail deletion must fail closed")
            finally:
                if reopened is not None:
                    reopened.close()

    def test_tampered_lease_projection_blocks_registry_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            with Registry.open(db) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)

            connection = sqlite3.connect(db)
            _enable_test_only_direct_tamper(connection)
            connection.execute(
                "UPDATE leases SET state = 'CLOSED', declared_ports_json = '[]' "
                "WHERE lease_id = 'lease-001'"
            )
            connection.commit()
            connection.close()

            with self.assertRaisesRegex(RegistryUnavailable, "projection"):
                Registry.open(db)

    def test_mid_session_projection_tamper_blocks_reads_and_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Registry.open(Path(tmp) / "registry.db") as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                _enable_test_only_direct_tamper(registry.connection)
                registry.connection.execute(
                    "UPDATE leases SET state = 'CLOSED' WHERE lease_id = 'lease-001'"
                )
                registry.connection.commit()
                with self.assertRaisesRegex(RegistryUnavailable, "projection"):
                    registry.get_lease("lease-001")
                with self.assertRaisesRegex(RegistryUnavailable, "projection"):
                    registry.transition(
                        "lease-001",
                        "PREPARING",
                        reason="must fail",
                        expected_generation=1,
                        ownership_token=TOKEN,
                    )
                registry.connection.rollback()

    def test_observation_only_reconciliation_rejects_stale_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Registry.open(Path(tmp) / "registry.db") as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                before_observations = registry.list_observations("lease-001")
                before_audit = registry.list_audit_events("lease-001")

                with self.assertRaisesRegex(OwnershipError, "^FENCED$"):
                    registry.record_reconciliation(
                        "lease-001",
                        classification="MATCH",
                        observed_identity={"pid": 1234},
                        target_state=None,
                        expected_generation=1,
                        ownership_token=b"y" * 32,
                    )

                self.assertEqual(
                    registry.list_observations("lease-001"), before_observations
                )
                self.assertEqual(registry.list_audit_events("lease-001"), before_audit)

    def test_tampered_observation_projection_blocks_registry_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            with Registry.open(db) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                registry.transition(
                    "lease-001",
                    "PREPARING",
                    reason="test",
                    expected_generation=1,
                    ownership_token=TOKEN,
                )
                registry.record_reconciliation(
                    "lease-001",
                    classification="MATCH",
                    observed_identity={"pid": 1234},
                    target_state=None,
                    expected_generation=1,
                    ownership_token=TOKEN,
                )

            connection = sqlite3.connect(db)
            connection.execute(
                "UPDATE observations SET classification = 'MISMATCH' "
                "WHERE lease_id = 'lease-001'"
            )
            connection.commit()
            connection.close()

            with self.assertRaisesRegex(RegistryUnavailable, "projection"):
                Registry.open(db)

    def test_runtime_validation_matches_nullable_and_integer_schema_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Registry.open(Path(tmp) / "registry.db") as registry:
                invalid_values = (
                    {"schema_version": True},
                    {"worktree_path": 123},
                    {"fence_generation": True},
                    {
                        "resource_identity": dict(
                            sample_lease()["resource_identity"], pid=True
                        )
                    },
                    {
                        "resource_identity": dict(
                            sample_lease()["resource_identity"],
                            executable_path=["not", "a", "path"],
                        )
                    },
                    {"created_at": "not-a-date"},
                    {"created_at": "2026-11-09 00:00:00+00:00"},
                )
                for changes in invalid_values:
                    lease = sample_lease()
                    lease.update(changes)
                    with self.subTest(changes=changes):
                        with self.assertRaises(LeaseValidationError):
                            registry.register_lease(lease, ownership_token=TOKEN)

    def test_v2_ownership_projection_requires_exact_lease_set(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)

            connection = sqlite3.connect(path)
            connection.row_factory = sqlite3.Row
            try:
                connection.execute(
                    "DELETE FROM lease_ownership WHERE lease_id = 'lease-001'"
                )
                row = connection.execute(
                    "SELECT * FROM audit_events WHERE event_type = 'lease.registered'"
                ).fetchone()
                payload = json.loads(row["payload_json"])
                payload.pop("ownership_projection_digest")
                payload_json = _canonical(payload)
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
                connection.execute(
                    """UPDATE audit_events
                       SET payload_json = ?, event_hash = ?
                       WHERE sequence = ?""",
                    (payload_json, event_hash, row["sequence"]),
                )
                connection.execute(
                    "UPDATE metadata SET value = ? WHERE key = 'audit_head'",
                    (event_hash,),
                )
                connection.commit()
            finally:
                connection.close()

            opened = None
            try:
                with self.assertRaisesRegex(RegistryUnavailable, "ownership"):
                    opened = Registry.open(path)
            finally:
                if opened is not None:
                    opened.close()

    def test_ownership_projection_tamper_matrix_blocks_registry_reopen(self):
        cases = (
            (
                "hash replacement",
                "UPDATE lease_ownership SET token_hash = ? WHERE lease_id = 'lease-001'",
                (b"x" * 32,),
            ),
            (
                "row deletion",
                "DELETE FROM lease_ownership WHERE lease_id = 'lease-001'",
                (),
            ),
            (
                "generation divergence",
                "UPDATE lease_ownership SET fence_generation = 2 WHERE lease_id = 'lease-001'",
                (),
            ),
            (
                "orphan insertion",
                "INSERT INTO lease_ownership(lease_id, fence_generation, token_hash) VALUES ('ghost', 1, ?)",
                (b"g" * 32,),
            ),
        )
        for name, statement, parameters in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "registry.db"
                with Registry.open(db) as registry:
                    registry.register_lease(sample_lease(), ownership_token=TOKEN)

                connection = sqlite3.connect(db)
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.execute(statement, parameters)
                connection.commit()
                connection.close()

                with self.assertRaisesRegex(
                    RegistryUnavailable, "ownership|foreign key"
                ):
                    Registry.open(db)

    def test_cross_lease_hash_swap_blocks_registry_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            with Registry.open(db) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                second = sample_lease()
                second["lease_id"] = "lease-002"
                second["project_path"] = "C:/work/obveri-second"
                second["worktree_path"] = "C:/work/obveri-second"
                registry.register_lease(second, ownership_token=TOKEN)
                hashes = dict(
                    registry.connection.execute(
                        "SELECT lease_id, token_hash FROM lease_ownership"
                    )
                )
                self.assertNotEqual(hashes["lease-001"], hashes["lease-002"])

            connection = sqlite3.connect(db)
            connection.execute(
                """UPDATE lease_ownership
                   SET token_hash = CASE lease_id
                       WHEN 'lease-001' THEN ?
                       WHEN 'lease-002' THEN ?
                   END
                   WHERE lease_id IN ('lease-001', 'lease-002')""",
                (hashes["lease-002"], hashes["lease-001"]),
            )
            connection.commit()
            connection.close()

            with self.assertRaisesRegex(RegistryUnavailable, "ownership"):
                Registry.open(db)

    def test_mid_session_ownership_tamper_blocks_reads_and_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Registry.open(Path(tmp) / "registry.db") as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
                registry.connection.execute(
                    "UPDATE lease_ownership SET token_hash = ? WHERE lease_id = ?",
                    (b"x" * 32, "lease-001"),
                )
                registry.connection.commit()

                with self.assertRaisesRegex(RegistryUnavailable, "ownership"):
                    registry.get_lease("lease-001")
                with self.assertRaisesRegex(RegistryUnavailable, "ownership"):
                    registry.transition(
                        "lease-001",
                        "PREPARING",
                        reason="must fail",
                        expected_generation=1,
                        ownership_token=TOKEN,
                    )
                registry.connection.rollback()

    def test_phase0_migration_failure_rolls_back_to_valid_schema_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            _create_phase0_registry(db)
            connection = sqlite3.connect(db)
            before_count = connection.execute(
                "SELECT COUNT(*) FROM audit_events"
            ).fetchone()[0]
            connection.close()

            with mock.patch(
                "obveri.registry.secrets.token_bytes",
                side_effect=RuntimeError("forced entropy failure"),
            ):
                with self.assertRaisesRegex(RegistryUnavailable, "migration failed"):
                    Registry.open(db)

            connection = sqlite3.connect(db)
            self.assertEqual(
                connection.execute(
                    "SELECT value FROM metadata WHERE key = 'schema_version'"
                ).fetchone()[0],
                "1",
            )
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertIsNone(
                connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'lease_ownership'"
                ).fetchone()
            )
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                before_count,
            )
            connection.close()

            with Registry.open(db) as migrated:
                self.assertEqual(migrated.schema_version, 2)
                self.assertTrue(migrated.verify_audit_chain())

    def test_downgraded_partial_v2_failure_is_rollback_clean(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            with Registry.open(path) as registry:
                registry.register_lease(sample_lease(), ownership_token=TOKEN)
            connection = sqlite3.connect(path)
            try:
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.execute("DROP TABLE lease_ownership")
                for trigger_name in (
                    "leases_insert_guard",
                    "leases_update_guard",
                    "leases_delete_guard",
                    "observations_insert_guard",
                ):
                    connection.execute(f'DROP TRIGGER "{trigger_name}"')
                connection.execute(
                    "UPDATE metadata SET value = '1' WHERE key = 'schema_version'"
                )
                connection.execute("PRAGMA user_version = 0")
                connection.commit()
                before_dump = tuple(connection.iterdump())
                before_user_version = connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]
            finally:
                connection.close()

            with self.assertRaisesRegex(RegistryUnavailable, "migration"):
                Registry.open(path)

            connection = sqlite3.connect(path)
            try:
                self.assertEqual(tuple(connection.iterdump()), before_dump)
                self.assertEqual(
                    connection.execute("PRAGMA user_version").fetchone()[0],
                    before_user_version,
                )
            finally:
                connection.close()

    def test_stale_migration_decision_rechecks_version_under_write_lock(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            _create_phase0_registry(path)
            first_connection = sqlite3.connect(path)
            second_connection = sqlite3.connect(path)
            first = Registry(path, first_connection)
            second = Registry(path, second_connection)
            try:
                self.assertEqual(Registry._verify_existing(first_connection), 1)
                self.assertEqual(Registry._verify_existing(second_connection), 1)
                first.verify_audit_chain()
                second.verify_audit_chain()

                first._migrate_v1_to_v2()
                second._migrate_v1_to_v2()

                self.assertEqual(first.schema_version, 2)
                self.assertEqual(second.schema_version, 2)
                self.assertTrue(first.verify_audit_chain())
                self.assertTrue(second.verify_audit_chain())
            finally:
                first.close()
                second.close()

    def test_stale_phase0_connection_cannot_write_after_migration(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "registry.db"
            _create_phase0_registry(path)
            stale = sqlite3.connect(path)
            registry = Registry.open(path)
            try:
                with self.assertRaises(sqlite3.DatabaseError):
                    stale.execute(
                        "UPDATE leases SET state = ?, updated_at = ? WHERE lease_id = ?",
                        ("PREPARING", "2026-11-10T00:00:00Z", "legacy-active"),
                    )
                stale.rollback()
                with self.assertRaises(sqlite3.DatabaseError):
                    stale.execute(
                        """INSERT INTO observations(
                               lease_id, observed_at, classification,
                               identity_json, observation_digest
                           ) VALUES (?, ?, ?, ?, ?)""",
                        (
                            "legacy-active",
                            "2026-11-10T00:00:00Z",
                            "MATCH",
                            "{}",
                            hashlib.sha256(b"{}").hexdigest(),
                        ),
                    )
                stale.rollback()
                self.assertEqual(registry.get_lease("legacy-active")["state"], "ACTIVE")
                self.assertTrue(registry.verify_audit_chain())
            finally:
                stale.close()
                registry.close()

    def test_migrated_phase0_leases_are_locked_without_a_recovery_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            _create_phase0_registry(db)
            with Registry.open(db) as registry:
                before_events = registry.list_audit_events("legacy-active")
                with self.assertRaisesRegex(OwnershipError, "^FENCED$"):
                    registry.transition(
                        "legacy-active",
                        "DRAINING",
                        reason="unknown legacy token must fail",
                        expected_generation=1,
                        ownership_token=TOKEN,
                    )
                self.assertEqual(registry.get_lease("legacy-active")["state"], "ACTIVE")
                self.assertEqual(
                    registry.list_audit_events("legacy-active"), before_events
                )

    def test_unknown_schema_version_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "resources.db"
            connection = sqlite3.connect(db)
            connection.execute(
                "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES ('schema_version', '99')"
            )
            connection.commit()
            connection.close()

            with self.assertRaisesRegex(
                RegistryUnavailable, "unsupported schema version"
            ):
                Registry.open(db)


if __name__ == "__main__":
    unittest.main()
