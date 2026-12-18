"""Fail-closed SQLite operational registry for Obveri Phase 1A."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

LEASE_SCHEMA_VERSION = 1
REGISTRY_SCHEMA_VERSION = 2
MAX_SQLITE_INTEGER = (1 << 63) - 1
GENESIS_HASH = "0" * 64
HEX_64 = re.compile(r"^[0-9a-fA-F]{64}$")
SCHEMA_SIGNATURES = {
    1: "8719653097f03ab604d3fb18faebe8f123caba6dd3b2043f8353fdaf4157129c",
    2: "447994d04eadba6cd9efca7e0000a1a9656a0db7c03448cf740ee5a916cbc6b9",
}
WRITE_GUARD_TRIGGERS = (
    (
        "leases_insert_guard",
        """CREATE TRIGGER leases_insert_guard
           BEFORE INSERT ON leases
           WHEN obveri_write_authorized() != 1
           BEGIN
               SELECT RAISE(ABORT, 'obveri fenced write required');
           END""",
    ),
    (
        "leases_update_guard",
        """CREATE TRIGGER leases_update_guard
           BEFORE UPDATE ON leases
           WHEN obveri_write_authorized() != 1
           BEGIN
               SELECT RAISE(ABORT, 'obveri fenced write required');
           END""",
    ),
    (
        "leases_delete_guard",
        """CREATE TRIGGER leases_delete_guard
           BEFORE DELETE ON leases
           WHEN obveri_write_authorized() != 1
           BEGIN
               SELECT RAISE(ABORT, 'obveri fenced write required');
           END""",
    ),
    (
        "observations_insert_guard",
        """CREATE TRIGGER observations_insert_guard
           BEFORE INSERT ON observations
           WHEN obveri_write_authorized() != 1
           BEGIN
               SELECT RAISE(ABORT, 'obveri fenced write required');
           END""",
    ),
)
RFC3339_TIMESTAMP = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)

LEASE_FIELDS = {
    "schema_version",
    "lease_id",
    "state",
    "project_path",
    "worktree_path",
    "owner_actor_id",
    "owner_session_id",
    "candidate_digest",
    "resource_type",
    "adapter",
    "assurance_level",
    "command_digest",
    "risk_class",
    "cleanup_policy",
    "declared_ports",
    "resource_identity",
    "fence_generation",
    "created_at",
    "updated_at",
    "expires_at",
}
OPTIONAL_LEASE_FIELDS = {"worktree_path", "expires_at"}
IDENTITY_FIELDS = {
    "host_id",
    "boot_id",
    "pid",
    "process_start_time",
    "executable_path",
    "containment_id",
    "observed_ports",
}
REQUIRED_IDENTITY_FIELDS = {
    "host_id",
    "boot_id",
    "pid",
    "process_start_time",
    "containment_id",
}
STATES = {
    "REQUESTED",
    "PREPARING",
    "STARTING",
    "ACTIVE",
    "RENEWED",
    "SUSPECT",
    "ORPHANED",
    "ADOPTING",
    "QUARANTINED",
    "EXPIRED",
    "DRAINING",
    "CLEANING",
    "CLOSED",
    "ABANDONED",
    "START_FAILED",
    "MISSING",
    "FAILED",
    "CLEANUP_BLOCKED",
}
TRANSITIONS = {
    "REQUESTED": {"PREPARING", "ABANDONED"},
    "PREPARING": {"STARTING", "ABANDONED", "START_FAILED"},
    "STARTING": {"ACTIVE", "START_FAILED", "MISSING", "QUARANTINED"},
    "ACTIVE": {
        "RENEWED",
        "SUSPECT",
        "DRAINING",
        "CLEANING",
        "FAILED",
        "MISSING",
        "QUARANTINED",
    },
    "RENEWED": {"ACTIVE", "SUSPECT", "DRAINING"},
    "SUSPECT": {"ACTIVE", "ORPHANED", "MISSING", "QUARANTINED"},
    "ORPHANED": {"ADOPTING", "QUARANTINED", "EXPIRED", "DRAINING"},
    "ADOPTING": {"ACTIVE", "QUARANTINED"},
    "QUARANTINED": {"DRAINING", "CLEANING"},
    "EXPIRED": {"DRAINING", "CLEANING"},
    "DRAINING": {"CLEANING", "CLOSED", "CLEANUP_BLOCKED", "MISSING"},
    "CLEANING": {"CLOSED", "CLEANUP_BLOCKED", "MISSING"},
    "CLEANUP_BLOCKED": {"CLEANING", "MISSING"},
    "CLOSED": set(),
    "ABANDONED": set(),
    "START_FAILED": set(),
    "MISSING": set(),
    "FAILED": set(),
}

TERMINAL_STATES = frozenset(
    state
    for state, allowed_transitions in TRANSITIONS.items()
    if not allowed_transitions
)


class RegistryUnavailable(RuntimeError):
    """Durable registry state cannot be trusted."""


class LeaseValidationError(ValueError):
    """A lease violates the versioned resource contract."""


class InvalidTransition(ValueError):
    """A requested lifecycle transition is not permitted."""


class OwnershipError(ValueError):
    """A lease control request lacks current fenced ownership authority."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _ownership_token_hash(
    lease_id: str, fence_generation: int, ownership_token: bytes
) -> bytes:
    lease_id_bytes = lease_id.encode("utf-8")
    return hashlib.sha256(
        b"obveri:lease-ownership:v1\0"
        + len(lease_id_bytes).to_bytes(4, "big")
        + lease_id_bytes
        + fence_generation.to_bytes(8, "big", signed=False)
        + ownership_token
    ).digest()


def _ownership_projection_digest(
    lease_id: str, fence_generation: int, token_hash: bytes
) -> str:
    return digest_text(
        canonical_json(
            {
                "lease_id": lease_id,
                "fence_generation": fence_generation,
                "token_hash": token_hash.hex(),
            }
        )
    )


def _validate_ownership_token(token: Any) -> bytes:
    if not isinstance(token, bytes) or len(token) != 32:
        raise OwnershipError("FENCED")
    return token


def _validate_expected_generation(value: Any) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 1 <= value <= MAX_SQLITE_INTEGER
    ):
        raise OwnershipError("FENCED")
    return value


def _validate_ports(value: Any, field: str) -> None:
    if not isinstance(value, list) or any(
        not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
        for port in value
    ):
        raise LeaseValidationError(f"{field} must contain valid TCP/UDP port numbers")
    if len(value) != len(set(value)):
        raise LeaseValidationError(f"{field} must not contain duplicates")


def _validate_timestamp(value: Any, field: str, *, nullable: bool = False) -> None:
    if value is None and nullable:
        return
    if not isinstance(value, str) or not RFC3339_TIMESTAMP.fullmatch(value):
        raise LeaseValidationError(f"{field} must be an RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00").replace("z", "+00:00")
        )
    except ValueError as exc:
        raise LeaseValidationError(f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise LeaseValidationError(f"{field} must include a timezone")


def validate_lease(lease: dict[str, Any]) -> None:
    if not isinstance(lease, dict):
        raise LeaseValidationError("lease must be an object")
    unknown = set(lease) - LEASE_FIELDS
    missing = (LEASE_FIELDS - OPTIONAL_LEASE_FIELDS) - set(lease)
    if unknown:
        raise LeaseValidationError(f"unknown or secret lease fields: {sorted(unknown)}")
    if missing:
        raise LeaseValidationError(f"missing lease fields: {sorted(missing)}")
    if (
        not isinstance(lease.get("schema_version"), int)
        or isinstance(lease["schema_version"], bool)
        or lease["schema_version"] != LEASE_SCHEMA_VERSION
    ):
        raise LeaseValidationError("schema_version must be integer 1")
    if lease.get("state") not in STATES:
        raise LeaseValidationError("unknown lease state")
    if lease.get("worktree_path") is not None and not isinstance(
        lease["worktree_path"], str
    ):
        raise LeaseValidationError("worktree_path must be a string or null")
    if len(lease.get("lease_id", "")) > 128:
        raise LeaseValidationError("lease_id must be at most 128 characters")
    for field in (
        "lease_id",
        "project_path",
        "owner_actor_id",
        "owner_session_id",
        "resource_type",
        "adapter",
        "command_digest",
        "candidate_digest",
        "risk_class",
        "cleanup_policy",
        "assurance_level",
        "created_at",
        "updated_at",
    ):
        if not isinstance(lease.get(field), str) or not lease[field]:
            raise LeaseValidationError(f"{field} must be a non-empty string")
    for field in ("candidate_digest", "command_digest"):
        if not HEX_64.fullmatch(lease[field]):
            raise LeaseValidationError(f"{field} must be a SHA-256 hex digest")
    if lease["assurance_level"] not in {
        "revision_bound",
        "snapshot_only",
        "observe_only",
    }:
        raise LeaseValidationError("invalid assurance_level")
    if lease["risk_class"] not in {"low", "medium", "high", "production"}:
        raise LeaseValidationError("invalid risk_class")
    if lease["cleanup_policy"] not in {"observe_only", "manual", "contained_expiry"}:
        raise LeaseValidationError("invalid cleanup_policy")
    if (
        not isinstance(lease.get("fence_generation"), int)
        or isinstance(lease["fence_generation"], bool)
        or lease["fence_generation"] < 1
        or lease["fence_generation"] > MAX_SQLITE_INTEGER
    ):
        raise LeaseValidationError("fence_generation must be a positive integer")
    for field in ("created_at", "updated_at"):
        _validate_timestamp(lease[field], field)
    _validate_timestamp(lease.get("expires_at"), "expires_at", nullable=True)
    _validate_ports(lease.get("declared_ports"), "declared_ports")
    identity = lease.get("resource_identity")
    if not isinstance(identity, dict):
        raise LeaseValidationError("resource_identity must be an object")
    if set(identity) - IDENTITY_FIELDS or not REQUIRED_IDENTITY_FIELDS.issubset(
        identity
    ):
        raise LeaseValidationError("resource_identity fields do not match schema v1")
    if (
        not isinstance(identity.get("pid"), int)
        or isinstance(identity["pid"], bool)
        or identity["pid"] < 1
    ):
        raise LeaseValidationError("resource_identity.pid must be positive")
    for field in REQUIRED_IDENTITY_FIELDS - {"pid"}:
        if not isinstance(identity.get(field), str) or not identity[field]:
            raise LeaseValidationError(f"resource_identity.{field} must be non-empty")
    executable_path = identity.get("executable_path")
    if executable_path is not None and not isinstance(executable_path, str):
        raise LeaseValidationError(
            "resource_identity.executable_path must be a string or null"
        )
    _validate_ports(
        identity.get("observed_ports", []), "resource_identity.observed_ports"
    )


def _lease_from_row(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    result["declared_ports"] = json.loads(result.pop("declared_ports_json"))
    result["resource_identity"] = json.loads(result.pop("resource_identity_json"))
    return result


def _canonical_scope_path(value: str | None) -> str | None:
    if value is None:
        return None
    return str(Path(value).expanduser().resolve()).casefold()


def _scope_conflict_codes(
    requested: dict[str, Any], existing: dict[str, Any]
) -> set[str]:
    if existing["state"] in TERMINAL_STATES:
        return set()
    codes: set[str] = set()
    same_project = _canonical_scope_path(
        existing["project_path"]
    ) == _canonical_scope_path(requested["project_path"])
    same_worktree = requested.get(
        "worktree_path"
    ) is not None and _canonical_scope_path(
        existing.get("worktree_path")
    ) == _canonical_scope_path(requested.get("worktree_path"))
    if same_project and existing["candidate_digest"] != requested["candidate_digest"]:
        codes.add("CANDIDATE_CONFLICT")
    elif same_worktree:
        codes.add("WORKTREE_CONFLICT")
    if set(existing["declared_ports"]) & set(requested["declared_ports"]):
        codes.add("LEASE_PORT_CONFLICT")
    return codes


def _lease_projection_digest(lease: dict[str, Any]) -> str:
    return digest_text(canonical_json(lease))


def _observation_projection_digest(
    *,
    lease_id: str,
    observed_at: str,
    classification: str,
    identity_json: str,
    observation_digest: str,
) -> str:
    return digest_text(
        canonical_json(
            {
                "lease_id": lease_id,
                "observed_at": observed_at,
                "classification": classification,
                "identity": json.loads(identity_json),
                "observation_digest": observation_digest,
            }
        )
    )


def _ensure_local_database_path(path: str | Path) -> None:
    raw = str(path)
    if raw.startswith(("\\\\", "//")):
        raise RegistryUnavailable("operational registry requires a local filesystem")
    if os.name == "nt":
        import ctypes

        expanded = Path(path).expanduser().absolute()
        drive = expanded.drive
        if drive:
            root = drive + "\\"
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(root)
            if drive_type == 4:  # DRIVE_REMOTE
                raise RegistryUnavailable(
                    "operational registry requires a local filesystem"
                )
        for candidate in (expanded.parent, *expanded.parents):
            if not candidate.exists():
                continue
            attributes = getattr(os.lstat(candidate), "st_file_attributes", 0)
            if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise RegistryUnavailable(
                    "operational registry rejects reparse-point database paths"
                )


def _install_write_guards(connection: sqlite3.Connection) -> None:
    for _name, statement in WRITE_GUARD_TRIGGERS:
        connection.execute(statement)


def _is_empty_uninitialized_database(connection: sqlite3.Connection) -> bool:
    object_count = connection.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
    ).fetchone()[0]
    user_version = connection.execute("PRAGMA user_version").fetchone()[0]
    return object_count == 0 and user_version == 0


def _validate_operational_storage(
    connection: sqlite3.Connection, schema_version: int
) -> None:
    invalid_storage_queries = [
        """SELECT 1 FROM metadata
           WHERE typeof(key) != 'text' OR typeof(value) != 'text' LIMIT 1""",
        """SELECT 1 FROM leases WHERE
               typeof(lease_id) != 'text'
               OR typeof(schema_version) != 'integer'
               OR typeof(state) != 'text'
               OR typeof(project_path) != 'text'
               OR typeof(worktree_path) NOT IN ('null', 'text')
               OR typeof(owner_actor_id) != 'text'
               OR typeof(owner_session_id) != 'text'
               OR typeof(candidate_digest) != 'text'
               OR typeof(resource_type) != 'text'
               OR typeof(adapter) != 'text'
               OR typeof(assurance_level) != 'text'
               OR typeof(command_digest) != 'text'
               OR typeof(risk_class) != 'text'
               OR typeof(cleanup_policy) != 'text'
               OR typeof(declared_ports_json) != 'text'
               OR typeof(resource_identity_json) != 'text'
               OR typeof(fence_generation) != 'integer'
               OR typeof(created_at) != 'text'
               OR typeof(updated_at) != 'text'
               OR typeof(expires_at) NOT IN ('null', 'text')
           LIMIT 1""",
        """SELECT 1 FROM observations WHERE
               typeof(observation_id) != 'integer'
               OR typeof(lease_id) != 'text'
               OR typeof(observed_at) != 'text'
               OR typeof(classification) != 'text'
               OR typeof(identity_json) != 'text'
               OR typeof(observation_digest) != 'text'
           LIMIT 1""",
        """SELECT 1 FROM audit_events WHERE
               typeof(sequence) != 'integer'
               OR typeof(occurred_at) != 'text'
               OR typeof(lease_id) NOT IN ('null', 'text')
               OR typeof(event_type) != 'text'
               OR typeof(payload_json) != 'text'
               OR typeof(previous_hash) != 'text'
               OR typeof(event_hash) != 'text'
           LIMIT 1""",
    ]
    if schema_version == REGISTRY_SCHEMA_VERSION:
        invalid_storage_queries.append(
            """SELECT 1 FROM lease_ownership WHERE
                   typeof(lease_id) != 'text'
                   OR typeof(fence_generation) != 'integer'
                   OR typeof(token_hash) != 'blob'
               LIMIT 1"""
        )
    try:
        if any(
            connection.execute(query).fetchone() for query in invalid_storage_queries
        ):
            raise RegistryUnavailable("operational registry storage type mismatch")
        metadata = dict(connection.execute("SELECT key, value FROM metadata"))
    except sqlite3.DatabaseError as exc:
        raise RegistryUnavailable("operational registry storage is invalid") from exc
    if set(metadata) != {"schema_version", "audit_head", "audit_count"}:
        raise RegistryUnavailable("operational registry metadata set is invalid")
    if metadata["schema_version"] != str(schema_version):
        raise RegistryUnavailable("operational registry schema marker is invalid")
    if not HEX_64.fullmatch(metadata["audit_head"]):
        raise RegistryUnavailable("operational registry audit head is invalid")
    if re.fullmatch(r"0|[1-9][0-9]*", metadata["audit_count"]) is None:
        raise RegistryUnavailable("operational registry audit count is invalid")


def _attest_operational_schema(
    connection: sqlite3.Connection, schema_version: int
) -> None:
    try:
        objects = [
            (object_type, name, table_name, " ".join(sql.split()))
            for object_type, name, table_name, sql in connection.execute(
                """SELECT type, name, tbl_name, sql
                   FROM sqlite_master
                   WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
                   ORDER BY type, name"""
            )
        ]
        signature = digest_text(canonical_json(objects))
        foreign_key_violations = list(connection.execute("PRAGMA foreign_key_check"))
    except (sqlite3.DatabaseError, TypeError) as exc:
        raise RegistryUnavailable("operational registry schema is invalid") from exc
    if signature != SCHEMA_SIGNATURES.get(schema_version):
        raise RegistryUnavailable("operational registry schema mismatch")
    if foreign_key_violations:
        raise RegistryUnavailable("operational registry foreign key violation")


class Registry:
    def __init__(self, path: Path, connection: sqlite3.Connection):
        self.path = path
        self.connection = connection
        self.connection.row_factory = sqlite3.Row
        self._write_authorized = False
        self.connection.create_function(
            "obveri_write_authorized",
            0,
            lambda: 1 if self._write_authorized else 0,
        )

    @classmethod
    def open(cls, path: str | Path) -> Registry:
        _ensure_local_database_path(path)
        database = Path(path).expanduser().resolve()
        _ensure_local_database_path(database)
        existed = database.exists()
        database.parent.mkdir(parents=True, exist_ok=True)
        try:
            connection = sqlite3.connect(database)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
            schema_version = None
            if existed and not _is_empty_uninitialized_database(connection):
                schema_version = cls._verify_existing(connection)
            else:
                cls._initialize(connection)
                _attest_operational_schema(connection, REGISTRY_SCHEMA_VERSION)
            registry = cls(database, connection)
            if schema_version == 1:
                registry.verify_audit_chain()
                registry._migrate_v1_to_v2()
            connection.execute("BEGIN")
            try:
                registry.verify_audit_chain()
            except BaseException:
                connection.rollback()
                raise
            else:
                connection.commit()
            return registry
        except BaseException as exc:
            try:
                connection.close()
            except (UnboundLocalError, sqlite3.Error):
                pass
            if isinstance(exc, RegistryUnavailable):
                raise
            if isinstance(exc, (sqlite3.DatabaseError, OSError)):
                raise RegistryUnavailable(
                    f"registry cannot be trusted: {database}"
                ) from exc
            raise

    @staticmethod
    def _initialize(connection: sqlite3.Connection) -> None:
        schema_script = """
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE leases (
                lease_id TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL CHECK (schema_version = 1),
                state TEXT NOT NULL,
                project_path TEXT NOT NULL,
                worktree_path TEXT,
                owner_actor_id TEXT NOT NULL,
                owner_session_id TEXT NOT NULL,
                candidate_digest TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                adapter TEXT NOT NULL,
                assurance_level TEXT NOT NULL,
                command_digest TEXT NOT NULL,
                risk_class TEXT NOT NULL,
                cleanup_policy TEXT NOT NULL,
                declared_ports_json TEXT NOT NULL,
                resource_identity_json TEXT NOT NULL,
                fence_generation INTEGER NOT NULL CHECK (fence_generation >= 1),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT
            );
            CREATE INDEX leases_scope_idx ON leases(project_path, worktree_path, state);
            CREATE TABLE lease_ownership (
                lease_id TEXT PRIMARY KEY
                    REFERENCES leases(lease_id) ON DELETE RESTRICT,
                fence_generation INTEGER NOT NULL CHECK (fence_generation >= 1),
                token_hash BLOB NOT NULL
                    CHECK (typeof(token_hash) = 'blob' AND length(token_hash) = 32)
            );
            CREATE TABLE observations (
                observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                lease_id TEXT NOT NULL REFERENCES leases(lease_id),
                observed_at TEXT NOT NULL,
                classification TEXT NOT NULL,
                identity_json TEXT NOT NULL,
                observation_digest TEXT NOT NULL
            );
            CREATE INDEX observations_lease_idx ON observations(lease_id, observation_id DESC);
            CREATE TABLE audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at TEXT NOT NULL,
                lease_id TEXT,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE
            );
        """
        connection.execute("BEGIN IMMEDIATE")
        try:
            if not _is_empty_uninitialized_database(connection):
                if Registry._verify_existing(connection) != REGISTRY_SCHEMA_VERSION:
                    raise RegistryUnavailable(
                        "cannot initialize over an existing operational registry"
                    )
                connection.commit()
                return
            for statement in schema_script.split(";"):
                if statement.strip():
                    connection.execute(statement)
            _install_write_guards(connection)
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES ('schema_version', ?)",
                (str(REGISTRY_SCHEMA_VERSION),),
            )
            connection.executemany(
                "INSERT INTO metadata(key, value) VALUES (?, ?)",
                (("audit_head", GENESIS_HASH), ("audit_count", "0")),
            )
            connection.execute("PRAGMA user_version = 2")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise

    @staticmethod
    def _verify_existing(connection: sqlite3.Connection) -> int:
        result = connection.execute("PRAGMA quick_check").fetchone()
        if result is None or result[0] != "ok":
            raise RegistryUnavailable("registry integrity check failed")
        try:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key = 'schema_version'"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise RegistryUnavailable("registry metadata is missing") from exc
        if row is None:
            raise RegistryUnavailable("registry schema version is missing")
        user_version = connection.execute("PRAGMA user_version").fetchone()[0]
        if row[0] == "1" and user_version == 0:
            _attest_operational_schema(connection, 1)
            _validate_operational_storage(connection, 1)
            return 1
        if (
            row[0] == str(REGISTRY_SCHEMA_VERSION)
            and user_version == REGISTRY_SCHEMA_VERSION
        ):
            _attest_operational_schema(connection, REGISTRY_SCHEMA_VERSION)
            _validate_operational_storage(connection, REGISTRY_SCHEMA_VERSION)
            return REGISTRY_SCHEMA_VERSION
        raise RegistryUnavailable(
            f"unsupported schema version: metadata={row[0]}, pragma={user_version}"
        )

    def _migrate_v1_to_v2(self) -> None:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            locked_version = self._verify_existing(self.connection)
            if locked_version == REGISTRY_SCHEMA_VERSION:
                self.verify_audit_chain()
                self.connection.commit()
                return
            self.verify_audit_chain()
            self.connection.execute(
                """CREATE TABLE lease_ownership (
                       lease_id TEXT PRIMARY KEY
                           REFERENCES leases(lease_id) ON DELETE RESTRICT,
                       fence_generation INTEGER NOT NULL
                           CHECK (fence_generation >= 1),
                       token_hash BLOB NOT NULL
                           CHECK (typeof(token_hash) = 'blob' AND length(token_hash) = 32)
                   )"""
            )
            for row in self.connection.execute(
                "SELECT * FROM leases ORDER BY lease_id"
            ).fetchall():
                lease = _lease_from_row(row)
                token_hash = _ownership_token_hash(
                    lease["lease_id"],
                    lease["fence_generation"],
                    secrets.token_bytes(32),
                )
                self.connection.execute(
                    """INSERT INTO lease_ownership(
                           lease_id, fence_generation, token_hash
                       ) VALUES (?, ?, ?)""",
                    (lease["lease_id"], lease["fence_generation"], token_hash),
                )
                self._append_audit(
                    lease["lease_id"],
                    "lease.ownership_migrated",
                    {
                        "lease_digest": _lease_projection_digest(lease),
                        "ownership_projection_digest": _ownership_projection_digest(
                            lease["lease_id"],
                            lease["fence_generation"],
                            token_hash,
                        ),
                    },
                )
            _install_write_guards(self.connection)
            self.connection.execute(
                "UPDATE metadata SET value = ? WHERE key = 'schema_version'",
                (str(REGISTRY_SCHEMA_VERSION),),
            )
            self.connection.execute("PRAGMA user_version = 2")
            _attest_operational_schema(self.connection, REGISTRY_SCHEMA_VERSION)
            self.verify_audit_chain()
            self.connection.commit()
        except BaseException as exc:
            self.connection.rollback()
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise RegistryUnavailable("registry v1 to v2 migration failed") from exc

    @property
    def schema_version(self) -> int:
        try:
            row = self.connection.execute(
                """SELECT value, typeof(value)
                   FROM metadata WHERE key = 'schema_version'"""
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise RegistryUnavailable("registry schema version is missing") from exc
        if row is None:
            raise RegistryUnavailable("registry schema version is missing")
        value, storage_type = row
        if storage_type != "text" or value not in {"1", str(REGISTRY_SCHEMA_VERSION)}:
            raise RegistryUnavailable("registry schema version is invalid")
        return int(value)

    @contextmanager
    def verified_snapshot(self):
        """Hold one verified SQLite snapshot for a complete read decision."""
        owns_transaction = not self.connection.in_transaction
        if owns_transaction:
            self.connection.execute("BEGIN")
        try:
            self.verify_audit_chain()
            yield
            if owns_transaction:
                self.connection.commit()
        except BaseException:
            if owns_transaction:
                try:
                    self.connection.rollback()
                except BaseException:
                    try:
                        self.connection.close()
                    except BaseException:
                        pass
            raise

    def _append_audit(
        self, lease_id: str | None, event_type: str, payload: dict[str, Any]
    ) -> None:
        prior = self.connection.execute(
            "SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = prior[0] if prior else GENESIS_HASH
        metadata = dict(
            self.connection.execute(
                "SELECT key, value FROM metadata WHERE key IN ('audit_head', 'audit_count')"
            )
        )
        if metadata.get("audit_head") != previous_hash:
            raise RegistryUnavailable("audit chain head mismatch")
        try:
            audit_count = int(metadata["audit_count"])
        except (KeyError, ValueError) as exc:
            raise RegistryUnavailable("audit chain count is missing") from exc

        occurred_at = utc_now()
        payload_json = canonical_json(payload)
        event_hash = digest_text(
            "\n".join(
                (previous_hash, occurred_at, lease_id or "", event_type, payload_json)
            )
        )
        self.connection.execute(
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
        self.connection.execute(
            "UPDATE metadata SET value = ? WHERE key = 'audit_head'", (event_hash,)
        )
        self.connection.execute(
            "UPDATE metadata SET value = ? WHERE key = 'audit_count'",
            (str(audit_count + 1),),
        )

    @contextmanager
    def _mutation(self):
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self.verify_audit_chain()
            self._write_authorized = True
            yield
            self.connection.commit()
        except BaseException:
            try:
                self.connection.rollback()
            except BaseException:
                try:
                    self.connection.close()
                except BaseException:
                    pass
            raise
        finally:
            self._write_authorized = False

    def register_lease(
        self, lease: dict[str, Any], *, ownership_token: bytes
    ) -> dict[str, Any]:
        token = _validate_ownership_token(ownership_token)
        validate_lease(lease)
        if lease["state"] != "REQUESTED":
            raise LeaseValidationError("new leases must begin in REQUESTED state")
        if lease["fence_generation"] != 1:
            raise LeaseValidationError("new leases must begin at fence_generation 1")
        identity_json = canonical_json(lease["resource_identity"])
        ports_json = canonical_json(lease["declared_ports"])
        try:
            with self._mutation():
                conflict_codes: set[str] = set()
                for row in self.connection.execute("SELECT * FROM leases"):
                    conflict_codes.update(
                        _scope_conflict_codes(lease, _lease_from_row(row))
                    )
                if conflict_codes:
                    raise LeaseValidationError(
                        "unresolved scope conflict: " + ",".join(sorted(conflict_codes))
                    )
                self.connection.execute(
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
                        lease.get("worktree_path"),
                        lease["owner_actor_id"],
                        lease["owner_session_id"],
                        lease["candidate_digest"],
                        lease["resource_type"],
                        lease["adapter"],
                        lease["assurance_level"],
                        lease["command_digest"],
                        lease["risk_class"],
                        lease["cleanup_policy"],
                        ports_json,
                        identity_json,
                        lease["fence_generation"],
                        lease["created_at"],
                        lease["updated_at"],
                        lease.get("expires_at"),
                    ),
                )
                stored = _lease_from_row(
                    self.connection.execute(
                        "SELECT * FROM leases WHERE lease_id = ?", (lease["lease_id"],)
                    ).fetchone()
                )
                token_hash = _ownership_token_hash(
                    stored["lease_id"], stored["fence_generation"], token
                )
                self.connection.execute(
                    """INSERT INTO lease_ownership(
                           lease_id, fence_generation, token_hash
                       ) VALUES (?, ?, ?)""",
                    (stored["lease_id"], stored["fence_generation"], token_hash),
                )
                self._append_audit(
                    lease["lease_id"],
                    "lease.registered",
                    {
                        "lease": stored,
                        "lease_digest": _lease_projection_digest(stored),
                        "ownership_projection_digest": _ownership_projection_digest(
                            stored["lease_id"],
                            stored["fence_generation"],
                            token_hash,
                        ),
                    },
                )
        except sqlite3.IntegrityError as exc:
            raise LeaseValidationError(
                f"lease cannot be registered: {lease['lease_id']}"
            ) from exc
        return self.get_lease(lease["lease_id"])

    def list_leases(self) -> list[dict[str, Any]]:
        with self.verified_snapshot():
            rows = list(
                self.connection.execute(
                    "SELECT * FROM leases ORDER BY created_at, lease_id"
                )
            )
            return [_lease_from_row(row) for row in rows]

    def get_lease(self, lease_id: str) -> dict[str, Any]:
        with self.verified_snapshot():
            row = self.connection.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                raise KeyError(lease_id)
            return _lease_from_row(row)

    def transition(
        self,
        lease_id: str,
        to_state: str,
        *,
        reason: str,
        expected_generation: int,
        ownership_token: bytes,
    ) -> dict[str, Any]:
        token = _validate_ownership_token(ownership_token)
        generation = _validate_expected_generation(expected_generation)
        if to_state not in STATES:
            raise InvalidTransition(f"unknown target state: {to_state}")
        if not isinstance(reason, str) or not reason.strip():
            raise InvalidTransition("transition reason must be non-empty")
        presented_hash = _ownership_token_hash(lease_id, generation, token)
        with self._mutation():
            row = self.connection.execute(
                """SELECT leases.*, lease_ownership.fence_generation AS owner_generation,
                          lease_ownership.token_hash AS owner_token_hash
                   FROM leases
                   LEFT JOIN lease_ownership
                     ON lease_ownership.lease_id = leases.lease_id
                   WHERE leases.lease_id = ?""",
                (lease_id,),
            ).fetchone()
            if (
                row is None
                or row["fence_generation"] != generation
                or row["owner_generation"] != generation
                or not isinstance(row["owner_token_hash"], bytes)
                or not hmac.compare_digest(row["owner_token_hash"], presented_hash)
            ):
                raise OwnershipError("FENCED")
            from_state = row["state"]
            if to_state not in TRANSITIONS[from_state]:
                raise InvalidTransition(f"cannot transition {from_state} to {to_state}")
            updated_at = utc_now()
            cursor = self.connection.execute(
                """UPDATE leases
                   SET state = ?, updated_at = ?
                   WHERE lease_id = ?
                     AND state = ?
                     AND fence_generation = ?
                     AND EXISTS (
                         SELECT 1 FROM lease_ownership AS ownership
                         WHERE ownership.lease_id = leases.lease_id
                           AND ownership.fence_generation = leases.fence_generation
                           AND ownership.token_hash = ?
                     )""",
                (
                    to_state,
                    updated_at,
                    lease_id,
                    from_state,
                    generation,
                    presented_hash,
                ),
            )
            if cursor.rowcount != 1:
                raise OwnershipError("FENCED")
            stored = _lease_from_row(
                self.connection.execute(
                    "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
                ).fetchone()
            )
            self._append_audit(
                lease_id,
                "lease.transitioned",
                {
                    "from_state": from_state,
                    "to_state": to_state,
                    "reason": reason,
                    "fence_generation": generation,
                    "lease_digest": _lease_projection_digest(stored),
                },
            )
        return self.get_lease(lease_id)

    def commit_closeout_receipt(
        self, lease_id: str, *, receipt_digest: str
    ) -> dict[str, Any]:
        if not isinstance(receipt_digest, str) or not HEX_64.fullmatch(receipt_digest):
            raise ValueError("receipt digest must be lowercase SHA-256")
        with self._mutation():
            row = self.connection.execute(
                "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            if row is None:
                raise KeyError(lease_id)
            lease = _lease_from_row(row)
            if lease["state"] != "CLOSED":
                raise InvalidTransition("receipt commitment requires a CLOSED lease")
            existing = list(
                self.connection.execute(
                    """SELECT payload_json FROM audit_events
                       WHERE lease_id = ? AND event_type = 'closeout.receipt_committed'
                       ORDER BY sequence""",
                    (lease_id,),
                )
            )
            if existing:
                if len(existing) != 1:
                    raise RegistryUnavailable("multiple receipt commitments exist")
                try:
                    payload = json.loads(existing[0]["payload_json"])
                except (json.JSONDecodeError, TypeError, UnicodeDecodeError) as exc:
                    raise RegistryUnavailable("receipt commitment is invalid") from exc
                if payload.get("receipt_digest") != receipt_digest:
                    raise RegistryUnavailable("receipt commitment digest mismatch")
                return lease
            self._append_audit(
                lease_id,
                "closeout.receipt_committed",
                {
                    "receipt_digest": receipt_digest,
                    "fence_generation": lease["fence_generation"],
                    "lease_digest": _lease_projection_digest(lease),
                },
            )
        return self.get_lease(lease_id)

    def record_reconciliation(
        self,
        lease_id: str,
        *,
        classification: str,
        observed_identity: dict[str, Any] | None,
        target_state: str | None,
        expected_generation: int | None = None,
        ownership_token: bytes | None = None,
    ) -> dict[str, Any]:
        allowed = {"MATCH", "MISSING", "MISMATCH", "UNREACHABLE", "EXITED"}
        if classification not in allowed:
            raise ValueError(f"unknown reconciliation classification: {classification}")
        mutates_state = target_state is not None
        token = _validate_ownership_token(ownership_token)
        generation = _validate_expected_generation(expected_generation)
        presented_hash = _ownership_token_hash(lease_id, generation, token)
        identity = observed_identity or {}
        identity_json = canonical_json(identity)
        observation_digest = digest_text(identity_json)
        observed_at = utc_now()
        with self._mutation():
            row = self.connection.execute(
                """SELECT leases.*, lease_ownership.fence_generation AS owner_generation,
                          lease_ownership.token_hash AS owner_token_hash
                   FROM leases
                   LEFT JOIN lease_ownership
                     ON lease_ownership.lease_id = leases.lease_id
                   WHERE leases.lease_id = ?""",
                (lease_id,),
            ).fetchone()
            if row is None:
                raise OwnershipError("FENCED")
            from_state = row["state"]
            if (
                row["fence_generation"] != generation
                or row["owner_generation"] != generation
                or not isinstance(row["owner_token_hash"], bytes)
                or not hmac.compare_digest(row["owner_token_hash"], presented_hash)
            ):
                raise OwnershipError("FENCED")
            if mutates_state:
                if target_state not in TRANSITIONS[from_state]:
                    raise InvalidTransition(
                        f"cannot reconcile {from_state} to {target_state}"
                    )
            self.connection.execute(
                """INSERT INTO observations(
                       lease_id, observed_at, classification, identity_json, observation_digest
                   ) VALUES (?, ?, ?, ?, ?)""",
                (
                    lease_id,
                    observed_at,
                    classification,
                    identity_json,
                    observation_digest,
                ),
            )
            if mutates_state:
                cursor = self.connection.execute(
                    """UPDATE leases
                       SET state = ?, updated_at = ?
                       WHERE lease_id = ?
                         AND state = ?
                         AND fence_generation = ?
                         AND EXISTS (
                             SELECT 1 FROM lease_ownership AS ownership
                             WHERE ownership.lease_id = leases.lease_id
                               AND ownership.fence_generation = leases.fence_generation
                               AND ownership.token_hash = ?
                         )""",
                    (
                        target_state,
                        observed_at,
                        lease_id,
                        from_state,
                        generation,
                        presented_hash,
                    ),
                )
                if cursor.rowcount != 1:
                    raise OwnershipError("FENCED")
            stored = _lease_from_row(
                self.connection.execute(
                    "SELECT * FROM leases WHERE lease_id = ?", (lease_id,)
                ).fetchone()
            )
            payload = {
                "classification": classification,
                "from_state": from_state,
                "to_state": target_state or from_state,
                "observation_digest": observation_digest,
                "observation_projection_digest": _observation_projection_digest(
                    lease_id=lease_id,
                    observed_at=observed_at,
                    classification=classification,
                    identity_json=identity_json,
                    observation_digest=observation_digest,
                ),
                "lease_digest": _lease_projection_digest(stored),
            }
            if generation is not None:
                payload["fence_generation"] = generation
            self._append_audit(lease_id, "resource.reconciled", payload)
        return self.get_lease(lease_id)

    def list_observations(self, lease_id: str) -> list[dict[str, Any]]:
        with self.verified_snapshot():
            rows = list(
                self.connection.execute(
                    "SELECT * FROM observations WHERE lease_id = ? ORDER BY observation_id DESC",
                    (lease_id,),
                )
            )
            observations = []
            for row in rows:
                observation = dict(row)
                observation["identity"] = json.loads(observation.pop("identity_json"))
                observations.append(observation)
            return observations

    def list_audit_events(self, lease_id: str | None = None) -> list[dict[str, Any]]:
        with self.verified_snapshot():
            if lease_id is None:
                rows = list(
                    self.connection.execute(
                        "SELECT * FROM audit_events ORDER BY sequence"
                    )
                )
            else:
                rows = list(
                    self.connection.execute(
                        "SELECT * FROM audit_events WHERE lease_id = ? ORDER BY sequence",
                        (lease_id,),
                    )
                )
            events = []
            for row in rows:
                try:
                    payload = json.loads(row["payload_json"])
                except (json.JSONDecodeError, TypeError, UnicodeDecodeError) as exc:
                    raise RegistryUnavailable("audit chain payload is invalid") from exc
                if not isinstance(payload, dict):
                    raise RegistryUnavailable("audit chain payload is invalid")
                payload.pop("ownership_projection_digest", None)
                events.append(
                    {
                        "sequence": row["sequence"],
                        "occurred_at": row["occurred_at"],
                        "lease_id": row["lease_id"],
                        "event_type": row["event_type"],
                        "payload": payload,
                    }
                )
            return events

    def verify_audit_chain(self) -> bool:
        schema_version = self.schema_version
        _attest_operational_schema(self.connection, schema_version)
        _validate_operational_storage(self.connection, schema_version)
        previous_hash = GENESIS_HASH
        event_count = 0
        expected_lease_digests: dict[str, str] = {}
        expected_ownership_digests: dict[str, str] = {}
        expected_fenced_generations: dict[str, int] = {}
        expected_observation_digests: list[str] = []
        for row in self.connection.execute(
            "SELECT * FROM audit_events ORDER BY sequence"
        ):
            if (
                not isinstance(row["occurred_at"], str)
                or (
                    row["lease_id"] is not None and not isinstance(row["lease_id"], str)
                )
                or not isinstance(row["event_type"], str)
                or not isinstance(row["payload_json"], str)
                or not isinstance(row["previous_hash"], str)
                or not isinstance(row["event_hash"], str)
            ):
                raise RegistryUnavailable("audit chain row is invalid")
            expected = digest_text(
                "\n".join(
                    (
                        previous_hash,
                        row["occurred_at"],
                        row["lease_id"] or "",
                        row["event_type"],
                        row["payload_json"],
                    )
                )
            )
            if row["previous_hash"] != previous_hash or row["event_hash"] != expected:
                raise RegistryUnavailable("audit chain integrity failure")
            try:
                payload = json.loads(row["payload_json"])
            except (json.JSONDecodeError, TypeError, UnicodeDecodeError) as exc:
                raise RegistryUnavailable("audit chain payload is invalid") from exc
            if not isinstance(payload, dict):
                raise RegistryUnavailable("audit chain payload is invalid")
            lease_id = row["lease_id"]
            if row["event_type"] in {
                "lease.registered",
                "lease.ownership_migrated",
                "lease.transitioned",
                "resource.reconciled",
                "closeout.receipt_committed",
            }:
                lease_digest = payload.get("lease_digest")
                if not lease_id or not isinstance(lease_digest, str):
                    raise RegistryUnavailable(
                        "authoritative projection seal is missing"
                    )
                expected_lease_digests[lease_id] = lease_digest
            if row["event_type"] == "lease.registered":
                registered = payload.get("lease")
                if (
                    not isinstance(registered, dict)
                    or not isinstance(payload.get("lease_digest"), str)
                    or registered.get("lease_id") != lease_id
                    or _lease_projection_digest(registered) != payload["lease_digest"]
                ):
                    raise RegistryUnavailable("registered lease projection is invalid")
                ownership_digest = payload.get("ownership_projection_digest")
                if ownership_digest is not None:
                    if (
                        not isinstance(ownership_digest, str)
                        or not HEX_64.fullmatch(ownership_digest)
                        or lease_id in expected_ownership_digests
                    ):
                        raise RegistryUnavailable("lease ownership seal is invalid")
                    expected_ownership_digests[lease_id] = ownership_digest
            if row["event_type"] == "lease.ownership_migrated":
                ownership_digest = payload.get("ownership_projection_digest")
                if (
                    not lease_id
                    or not isinstance(ownership_digest, str)
                    or not HEX_64.fullmatch(ownership_digest)
                    or lease_id in expected_ownership_digests
                ):
                    raise RegistryUnavailable("lease ownership seal is invalid")
                expected_ownership_digests[lease_id] = ownership_digest
            state_changing_event = row["event_type"] == "lease.transitioned" or (
                row["event_type"] == "resource.reconciled"
                and payload.get("from_state") != payload.get("to_state")
            )
            if lease_id in expected_ownership_digests and state_changing_event:
                fenced_generation = payload.get("fence_generation")
                if (
                    not isinstance(fenced_generation, int)
                    or isinstance(fenced_generation, bool)
                    or fenced_generation < 1
                    or (
                        lease_id in expected_fenced_generations
                        and expected_fenced_generations[lease_id] != fenced_generation
                    )
                ):
                    raise RegistryUnavailable(
                        "owned mutation audit fencing evidence is invalid"
                    )
                expected_fenced_generations[lease_id] = fenced_generation
            if row["event_type"] == "resource.reconciled":
                observation_digest = payload.get("observation_projection_digest")
                if not isinstance(observation_digest, str):
                    raise RegistryUnavailable("observation projection seal is missing")
                expected_observation_digests.append(observation_digest)
            previous_hash = row["event_hash"]
            event_count += 1
        metadata = dict(
            self.connection.execute(
                "SELECT key, value FROM metadata WHERE key IN ('audit_head', 'audit_count')"
            )
        )
        try:
            sealed_count = int(metadata["audit_count"])
        except (KeyError, ValueError) as exc:
            raise RegistryUnavailable("audit chain seal is missing") from exc
        if metadata.get("audit_head") != previous_hash or sealed_count != event_count:
            raise RegistryUnavailable("audit chain seal mismatch")

        actual_lease_digests: dict[str, str] = {}
        actual_lease_generations: dict[str, int] = {}
        try:
            for row in self.connection.execute(
                "SELECT * FROM leases ORDER BY lease_id"
            ):
                lease = _lease_from_row(row)
                validate_lease(lease)
                actual_lease_digests[lease["lease_id"]] = _lease_projection_digest(
                    lease
                )
                actual_lease_generations[lease["lease_id"]] = lease["fence_generation"]
        except (
            json.JSONDecodeError,
            LeaseValidationError,
            TypeError,
            UnicodeDecodeError,
        ) as exc:
            raise RegistryUnavailable(
                "authoritative lease projection is invalid"
            ) from exc
        if actual_lease_digests != expected_lease_digests:
            raise RegistryUnavailable(
                "authoritative lease projection integrity failure"
            )
        if any(
            actual_lease_generations.get(lease_id) != generation
            for lease_id, generation in expected_fenced_generations.items()
        ):
            raise RegistryUnavailable("owned mutation audit fencing evidence is stale")

        if schema_version == REGISTRY_SCHEMA_VERSION:
            actual_ownership_digests: dict[str, str] = {}
            try:
                rows = self.connection.execute(
                    """SELECT lease_id, fence_generation, token_hash
                       FROM lease_ownership ORDER BY lease_id"""
                )
                for row in rows:
                    token_hash = row["token_hash"]
                    if (
                        row["lease_id"] not in actual_lease_generations
                        or not isinstance(row["fence_generation"], int)
                        or row["fence_generation"]
                        != actual_lease_generations[row["lease_id"]]
                        or not isinstance(token_hash, bytes)
                        or len(token_hash) != 32
                    ):
                        raise RegistryUnavailable(
                            "lease ownership projection is invalid"
                        )
                    actual_ownership_digests[row["lease_id"]] = (
                        _ownership_projection_digest(
                            row["lease_id"], row["fence_generation"], token_hash
                        )
                    )
            except sqlite3.DatabaseError as exc:
                raise RegistryUnavailable(
                    "lease ownership projection is missing"
                ) from exc
            if set(expected_ownership_digests) != set(actual_lease_digests):
                raise RegistryUnavailable(
                    "authoritative lease ownership set is incomplete"
                )
            if actual_ownership_digests != expected_ownership_digests:
                raise RegistryUnavailable(
                    "authoritative lease ownership projection integrity failure"
                )

        actual_observation_digests: list[str] = []
        try:
            for row in self.connection.execute(
                "SELECT * FROM observations ORDER BY observation_id"
            ):
                if digest_text(row["identity_json"]) != row["observation_digest"]:
                    raise RegistryUnavailable(
                        "authoritative observation projection integrity failure"
                    )
                actual_observation_digests.append(
                    _observation_projection_digest(
                        lease_id=row["lease_id"],
                        observed_at=row["observed_at"],
                        classification=row["classification"],
                        identity_json=row["identity_json"],
                        observation_digest=row["observation_digest"],
                    )
                )
        except (json.JSONDecodeError, TypeError, UnicodeDecodeError) as exc:
            raise RegistryUnavailable(
                "authoritative observation projection is invalid"
            ) from exc
        if actual_observation_digests != expected_observation_digests:
            raise RegistryUnavailable(
                "authoritative observation projection integrity failure"
            )
        return True

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
