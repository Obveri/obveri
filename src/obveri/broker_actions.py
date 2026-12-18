"""Broker-owned Golden Path actions: preflight, contained spawn, and lease saga."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .broker import BrokerSafeError
from .broker_state import BrokerStateStore, BrokerStateUnavailable
from .doctor import collect_doctor_report
from .observer import LocalProcessObserver
from .preflight import LocalPortObserver, preflight_scope
from .receipts import ReceiptStore, ReceiptUnavailable
from .registry import TRANSITIONS, Registry, RegistryUnavailable
from .windows_runtime import (
    ContainmentNotOwned,
    RuntimeUnavailable,
    WindowsJobRuntime,
)

_START_KEYS = frozenset(
    {
        "lease_id",
        "project_path",
        "worktree_path",
        "owner_actor_id",
        "owner_session_id",
        "candidate_digest",
        "argv",
        "cwd",
        "declared_ports",
        "risk_class",
    }
)
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
ReadinessProbe = Callable[[], dict[str, Any]]
_FaultHook = Callable[[str, dict[str, Any]], None]
_REQUIRED_READINESS_CHECKS = frozenset(
    {
        "package",
        "platform",
        "launcher:obveri",
        "launcher:obveri-broker",
        "registry_path",
        "state_directory",
        "receipt_directory",
    }
)


class GoldenPathActionError(BrokerSafeError):
    """A Golden Path action was blocked or could not complete safely."""

    def __init__(self, message: str, *, code: str = "ACTION_FAILED") -> None:
        super().__init__(message, code=code)


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _digest(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _readiness_evidence(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict) or set(report) != {
        "schema_version",
        "ok",
        "summary",
        "checks",
        "read_only",
    }:
        raise ValueError("readiness report shape is invalid")
    if (
        type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or report["read_only"] is not True
    ):
        raise ValueError("readiness report contract is unsupported")
    summary = report["summary"]
    if not isinstance(summary, dict) or set(summary) != {
        "pass",
        "warn",
        "block",
        "total",
    }:
        raise ValueError("readiness summary shape is invalid")
    if any(type(summary[key]) is not int or summary[key] < 0 for key in summary):
        raise ValueError("readiness summary counts are invalid")
    checks = report["checks"]
    if not isinstance(checks, list) or any(
        not isinstance(check, dict)
        or not isinstance(check.get("name"), str)
        or not isinstance(check.get("detail"), str)
        or check.get("status") not in {"PASS", "WARN", "BLOCK"}
        for check in checks
    ):
        raise ValueError("readiness checks are invalid")
    check_names = [check["name"] for check in checks]
    if (
        len(set(check_names)) != len(check_names)
        or set(check_names) != _REQUIRED_READINESS_CHECKS
    ):
        raise ValueError("required readiness checks are unavailable")
    counts = {
        status.lower(): sum(check["status"] == status for check in checks)
        for status in ("PASS", "WARN", "BLOCK")
    }
    if (
        summary["total"] != len(checks)
        or any(summary[key] != counts[key] for key in counts)
        or report["ok"] is not (summary["block"] == 0)
    ):
        raise ValueError("readiness report is internally inconsistent")
    return {
        "schema_version": 1,
        "policy_version": "broker-start-readiness-v1",
        "observed_at": _now(),
        "summary": dict(summary),
        "report_digest": _digest(report),
    }


def _receipt_preparation_proof(body: dict[str, Any], ownership_token: bytes) -> str:
    encoded = json.dumps(
        body,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(
        ownership_token,
        b"obveri:closeout-receipt-preparation:v1\0" + encoded,
        hashlib.sha256,
    ).hexdigest()


def _receipt_digest(body: dict[str, Any]) -> str:
    raw = (
        json.dumps(
            body,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


_SAFE_ENVIRONMENT_KEYS = (
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATH",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "XDG_RUNTIME_DIR",
    "XDG_STATE_HOME",
)


def _safe_child_environment() -> dict[str, str]:
    environment = {
        key: os.environ[key] for key in _SAFE_ENVIRONMENT_KEYS if key in os.environ
    }
    environment["OBVERI_BROKERED"] = "1"
    return environment


def _validate_start(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict) or set(payload) != _START_KEYS:
        raise GoldenPathActionError(
            "start payload shape is invalid", code="INVALID_PAYLOAD"
        )
    for key in ("lease_id", "owner_actor_id", "owner_session_id"):
        if not isinstance(payload[key], str) or not _ID.fullmatch(payload[key]):
            raise GoldenPathActionError(f"{key} is invalid", code="INVALID_PAYLOAD")
    if not isinstance(payload["candidate_digest"], str) or not _SHA256.fullmatch(
        payload["candidate_digest"]
    ):
        raise GoldenPathActionError(
            "candidate_digest must be lowercase SHA-256 hex", code="INVALID_PAYLOAD"
        )
    if payload["risk_class"] != "low":
        raise GoldenPathActionError(
            "Golden Path Alpha permits low-risk processes only", code="INVALID_PAYLOAD"
        )
    argv = payload["argv"]
    if (
        not isinstance(argv, list)
        or not argv
        or any(not isinstance(item, str) or not item or "\x00" in item for item in argv)
    ):
        raise GoldenPathActionError("argv is invalid", code="INVALID_PAYLOAD")
    executable = Path(argv[0]).expanduser()
    if not executable.is_absolute() or not executable.is_file():
        raise GoldenPathActionError(
            "argv[0] must be an existing absolute executable", code="INVALID_PAYLOAD"
        )
    ports = payload["declared_ports"]
    if (
        not isinstance(ports, list)
        or len(ports) != len(set(ports))
        or any(
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
            for port in ports
        )
    ):
        raise GoldenPathActionError("declared_ports is invalid", code="INVALID_PAYLOAD")
    for key in ("project_path", "worktree_path", "cwd"):
        if not isinstance(payload[key], str) or not payload[key].strip():
            raise GoldenPathActionError(f"{key} is invalid", code="INVALID_PAYLOAD")
    project = Path(payload["project_path"]).expanduser().resolve()
    worktree = Path(payload["worktree_path"]).expanduser().resolve()
    cwd = Path(payload["cwd"]).expanduser().resolve()
    if not project.is_dir() or not worktree.is_dir() or not cwd.is_dir():
        raise GoldenPathActionError(
            "project, worktree, and cwd must exist", code="INVALID_PAYLOAD"
        )
    if not cwd.is_relative_to(worktree):
        raise GoldenPathActionError(
            "cwd must be inside the declared worktree", code="INVALID_PAYLOAD"
        )
    normalized = dict(payload)
    normalized["project_path"] = str(project)
    normalized["worktree_path"] = str(worktree)
    normalized["cwd"] = str(cwd)
    normalized["argv"] = [str(executable.resolve()), *argv[1:]]
    normalized["declared_ports"] = sorted(ports)
    return normalized


class GoldenPathActions:
    def __init__(
        self,
        *,
        registry: Registry,
        state: BrokerStateStore,
        runtime: WindowsJobRuntime,
        receipts: ReceiptStore | None = None,
        readiness_probe: ReadinessProbe | None = None,
        _fault_hook: _FaultHook | None = None,
    ) -> None:
        self.registry = registry
        self.state = state
        self.runtime = runtime
        self.receipts = receipts or ReceiptStore(state.directory / "receipts")
        # Private composition-only test seam. It is never populated from IPC,
        # CLI arguments, or environment variables and is inert in production.
        self._fault_hook = _fault_hook
        self._readiness_probe = readiness_probe or (
            lambda: collect_doctor_report(
                registry_path=str(self.registry.path),
                state_directory=str(self.state.directory),
                receipt_directory=str(self.receipts.directory),
            )
        )

    def action_map(self):
        return {
            "start": self.start,
            "probe": self.probe,
            "status": self.status,
            "closeout": self.closeout,
        }

    def start(self, payload: dict[str, Any]) -> dict[str, Any]:
        request = _validate_start(payload)
        try:
            readiness = self._readiness_probe()
            readiness_evidence = _readiness_evidence(readiness)
            readiness_evidence["lease_id"] = request["lease_id"]
            readiness_evidence["candidate_digest"] = request["candidate_digest"]
        except Exception as exc:
            raise GoldenPathActionError(
                "readiness evidence is unavailable", code="READINESS_BLOCKED"
            ) from exc
        if readiness["ok"] is not True:
            raise GoldenPathActionError(
                "readiness policy blocked lifecycle start", code="READINESS_BLOCKED"
            )
        self._drain_compensation_releases()
        decision = preflight_scope(
            self.registry,
            project_path=request["project_path"],
            worktree_path=request["worktree_path"],
            candidate_digest=request["candidate_digest"],
            ports=request["declared_ports"],
        )
        if not decision["allowed"]:
            codes = sorted({item["code"] for item in decision["blockers"]})
            raise GoldenPathActionError(
                "preflight blocked: " + ",".join(codes), code="PREFLIGHT_BLOCKED"
            )

        identity = self.runtime.prepare(
            request["argv"],
            cwd=request["cwd"],
            env=_safe_child_environment(),
        )
        containment_id = identity["containment_id"]
        ownership_token = secrets.token_bytes(32)
        control_saved = False
        registered = False
        current_state: str | None = None
        try:
            if self._fault_hook is not None:
                self._fault_hook("after_prepare", {"action": "start"})
            self.state.put_lease_control(
                request["lease_id"],
                ownership_token=ownership_token,
                fence_generation=1,
                containment_id=containment_id,
                pid=identity["pid"],
            )
            control_saved = True
            timestamp = _now()
            lease = {
                "schema_version": 1,
                "lease_id": request["lease_id"],
                "state": "REQUESTED",
                "project_path": request["project_path"],
                "worktree_path": request["worktree_path"],
                "owner_actor_id": request["owner_actor_id"],
                "owner_session_id": request["owner_session_id"],
                "candidate_digest": request["candidate_digest"],
                "resource_type": "local_process",
                "adapter": "windows-job-broker-v1" if sys.platform == "win32" else "posix-pgid-broker-v1",
                "assurance_level": "snapshot_only",
                "command_digest": _digest(
                    {"argv": request["argv"], "cwd": request["cwd"]}
                ),
                "risk_class": request["risk_class"],
                "cleanup_policy": "contained_expiry",
                "declared_ports": request["declared_ports"],
                "resource_identity": identity,
                "fence_generation": 1,
                "created_at": timestamp,
                "updated_at": timestamp,
                "expires_at": None,
            }
            self.registry.register_lease(lease, ownership_token=ownership_token)
            registered = True
            current_state = "REQUESTED"
            for target in ("PREPARING", "STARTING"):
                self.registry.transition(
                    request["lease_id"],
                    target,
                    reason=f"broker start saga entered {target}",
                    expected_generation=1,
                    ownership_token=ownership_token,
                )
                current_state = target
            self.runtime.resume(containment_id)
            if self._fault_hook is not None:
                self._fault_hook("after_resume", {"action": "start"})
            self.registry.transition(
                request["lease_id"],
                "ACTIVE",
                reason="broker resumed the durably registered workload",
                expected_generation=1,
                ownership_token=ownership_token,
            )
            current_state = "ACTIVE"
        except BaseException as original:
            compensation_errors: list[BaseException] = []
            terminated = False
            registry_resolved = not registered
            try:
                self.runtime.terminate(containment_id, timeout=5.0)
                terminated = True
            except BaseException as exc:  # noqa: BLE001 - compensation covers interruptions
                compensation_errors.append(exc)
            if (
                registered
                and terminated
                and current_state
                in {
                    "REQUESTED",
                    "PREPARING",
                    "STARTING",
                }
            ):
                terminal = (
                    "ABANDONED" if current_state == "REQUESTED" else "START_FAILED"
                )
                try:
                    self.registry.transition(
                        request["lease_id"],
                        terminal,
                        reason="broker start saga compensated after failure",
                        expected_generation=1,
                        ownership_token=ownership_token,
                    )
                    registry_resolved = True
                except BaseException as exc:  # noqa: BLE001 - compensation covers interruptions
                    compensation_errors.append(exc)
            if terminated and registry_resolved:
                if control_saved:
                    try:
                        self.state.mark_release_pending(request["lease_id"])
                        pending = self.state.get_lease_control(request["lease_id"])
                        self._finish_release(request["lease_id"], pending)
                    except BaseException as exc:  # noqa: BLE001 - compensation covers interruptions
                        compensation_errors.append(exc)
                else:
                    try:
                        self.runtime.release(containment_id)
                    except BaseException as exc:  # noqa: BLE001 - compensation covers interruptions
                        compensation_errors.append(exc)
            if compensation_errors:
                raise GoldenPathActionError(
                    "start failed and compensation could not be proven complete",
                    code="START_COMPENSATION_INCOMPLETE",
                ) from original
            raise GoldenPathActionError(
                "start failed and was compensated", code="START_FAILED"
            ) from original

        if self._fault_hook is not None:
            self._fault_hook("after_active", {"action": "start"})

        return {
            "lease_id": request["lease_id"],
            "state": "ACTIVE",
            "pid": identity["pid"],
            "process_start_time": identity["process_start_time"],
            "containment_id": containment_id,
            "fence_generation": 1,
            "candidate_digest": request["candidate_digest"],
            "readiness": readiness_evidence,
        }

    def _authority(self, lease_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            lease = self.registry.get_lease(lease_id)
            control = self.state.get_lease_control(lease_id)
        except (BrokerStateUnavailable, KeyError) as exc:
            raise GoldenPathActionError(
                "lease authority is unavailable", code="AUTHORITY_UNAVAILABLE"
            ) from exc
        identity = lease["resource_identity"]
        if (
            control["fence_generation"] != lease["fence_generation"]
            or control["containment_id"] != identity["containment_id"]
            or control["pid"] != identity["pid"]
        ):
            raise GoldenPathActionError(
                "broker authority does not match the lease", code="AUTHORITY_MISMATCH"
            )
        return lease, control

    @staticmethod
    def _same_identity(observed: dict[str, Any], expected: dict[str, Any]) -> bool:
        return all(
            observed.get(field) == expected.get(field)
            for field in ("pid", "process_start_time", "containment_id")
        )

    def _finish_release(self, lease_id: str, control: dict[str, Any]) -> None:
        try:
            self.runtime.release(control["containment_id"])
        except ContainmentNotOwned:
            pass
        except RuntimeUnavailable as exc:
            raise GoldenPathActionError(
                "containment release remains pending", code="RELEASE_PENDING"
            ) from exc
        try:
            self.state.remove_lease_control(lease_id)
        except BrokerStateUnavailable as exc:
            raise GoldenPathActionError(
                "containment release tombstone remains pending",
                code="RELEASE_PENDING",
            ) from exc

    def _drain_compensation_releases(self) -> None:
        for lease_id, control in self.state.list_lease_controls().items():
            if (
                control["release_state"] == "RELEASE_PENDING"
                and control["receipt_digest"] is None
            ):
                self._finish_release(lease_id, control)

    @staticmethod
    def _terminal_status(lease: dict[str, Any]) -> dict[str, Any]:
        identity = lease["resource_identity"]
        return {
            "lease_id": lease["lease_id"],
            "state": lease["state"],
            "classification": "TERMINAL",
            "pid": identity["pid"],
            "process_start_time": identity["process_start_time"],
            "containment_id": identity["containment_id"],
            "candidate_digest": lease["candidate_digest"],
            "exit_code": None,
        }

    def probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Inspect authoritative runtime identity without durable reconciliation."""
        return self._status(payload, persist=False)

    def status(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._status(payload, persist=True)

    def _status(
        self, payload: dict[str, Any], *, persist: bool
    ) -> dict[str, Any]:
        if (
            not isinstance(payload, dict)
            or set(payload) != {"lease_id"}
            or not isinstance(payload["lease_id"], str)
            or not _ID.fullmatch(payload["lease_id"])
        ):
            raise GoldenPathActionError(
                "status payload is invalid", code="INVALID_PAYLOAD"
            )
        try:
            lease = self.registry.get_lease(payload["lease_id"])
        except KeyError as exc:
            raise GoldenPathActionError(
                "lease authority is unavailable", code="AUTHORITY_UNAVAILABLE"
            ) from exc
        try:
            control = self.state.get_lease_control(payload["lease_id"])
        except BrokerStateUnavailable as exc:
            if not TRANSITIONS[lease["state"]]:
                return self._terminal_status(lease)
            raise GoldenPathActionError(
                "lease authority is unavailable", code="AUTHORITY_UNAVAILABLE"
            ) from exc
        if not TRANSITIONS[lease["state"]]:
            if (
                persist
                and lease["state"] in {"MISSING", "QUARANTINED"}
                and control["release_state"] == "OWNED"
            ):
                try:
                    self.runtime.observe(control["containment_id"])
                except ContainmentNotOwned:
                    try:
                        self.state.mark_authority_lost(payload["lease_id"])
                    except (BrokerStateUnavailable, OSError) as exc:
                        raise GoldenPathActionError(
                            "lost containment authority retirement remains pending",
                            code="AUTHORITY_RETIREMENT_PENDING",
                        ) from exc
                    control = {**control, "release_state": "LOST"}
            terminal = self._terminal_status(lease)
            if control["release_state"] == "LOST":
                terminal["classification"] = (
                    "MISSING" if lease["state"] == "MISSING" else "MISMATCH"
                )
            return terminal
        if control["release_state"] == "RELEASE_PENDING":
            return self._terminal_status(lease)
        expected = lease["resource_identity"]
        classification: str
        target_state: str | None
        observed: dict[str, Any] | None
        authority_lost = control["release_state"] == "LOST"
        if authority_lost:
            # LOST retires containment mutation authority, not the fenced
            # evidence needed to observe a reused PID until it disappears.
            observed = LocalProcessObserver().observe(control["pid"])
            if observed is None:
                classification = "MISSING"
                target_state = (
                    "DRAINING" if lease["state"] == "QUARANTINED" else "MISSING"
                )
            else:
                classification = "MISMATCH"
                target_state = "QUARANTINED"
        else:
            try:
                runtime_observation = self.runtime.observe(control["containment_id"])
            except ContainmentNotOwned:
                authority_lost = True
                observed = LocalProcessObserver().observe(control["pid"])
                if observed is None:
                    classification = "MISSING"
                    target_state = (
                        "DRAINING"
                        if lease["state"] == "QUARANTINED"
                        else "MISSING"
                    )
                else:
                    classification = "MISMATCH"
                    target_state = "QUARANTINED"
            else:
                # Identity is authoritative before either liveness or an exit DWORD is
                # interpreted.  A dead-looking observation with the wrong identity is
                # evidence of PID/handle confusion, never proof of child completion.
                if not self._same_identity(runtime_observation, expected):
                    observed = runtime_observation
                    classification = "MISMATCH"
                    target_state = "QUARANTINED"
                elif not runtime_observation.get("alive"):
                    exit_code = runtime_observation.get("exit_code")
                    if (
                        type(exit_code) is not int
                        or not 0 <= exit_code <= 0xFFFFFFFF
                    ):
                        raise GoldenPathActionError(
                            "contained process exit code is invalid",
                            code="EVIDENCE_BLOCKED",
                        )
                    observed = {
                        key: value
                        for key, value in runtime_observation.items()
                        if key not in {"alive", "exit_code"}
                    }
                    classification = "EXITED"
                    target_state = (
                        "DRAINING"
                        if lease["state"]
                        in {
                            "ACTIVE",
                            "RENEWED",
                            "ORPHANED",
                            "QUARANTINED",
                            "EXPIRED",
                        }
                        else None
                    )
                else:
                    observed = {
                        key: value
                        for key, value in runtime_observation.items()
                        if key not in {"alive", "exit_code"}
                    }
                    classification = "MATCH"
                    target_state = None

        stored = lease
        if persist:
            transition_allowed = target_state in TRANSITIONS[lease["state"]]
            stable_lost_observation = (
                control["release_state"] == "LOST" and not transition_allowed
            )
            if not stable_lost_observation:
                if not transition_allowed:
                    target_state = None
                if target_state is None:
                    stored = self.registry.record_reconciliation(
                        lease["lease_id"],
                        classification=classification,
                        observed_identity=observed,
                        target_state=None,
                        expected_generation=control["fence_generation"],
                        ownership_token=control["ownership_token"],
                    )
                else:
                    stored = self.registry.record_reconciliation(
                        lease["lease_id"],
                        classification=classification,
                        observed_identity=observed,
                        target_state=target_state,
                        expected_generation=control["fence_generation"],
                        ownership_token=control["ownership_token"],
                    )
            if authority_lost and control["release_state"] == "OWNED":
                try:
                    self.state.mark_authority_lost(lease["lease_id"])
                except (BrokerStateUnavailable, OSError) as exc:
                    raise GoldenPathActionError(
                        "lost containment authority retirement remains pending",
                        code="AUTHORITY_RETIREMENT_PENDING",
                    ) from exc
        result = {
            "lease_id": lease["lease_id"],
            "state": stored["state"],
            "classification": classification,
            "pid": control["pid"],
            "process_start_time": expected["process_start_time"],
            "containment_id": expected["containment_id"],
            "candidate_digest": lease["candidate_digest"],
            "exit_code": exit_code if classification == "EXITED" else None,
        }
        return result

    @staticmethod
    def _exact_json(actual: Any, expected: Any) -> bool:
        if type(actual) is not type(expected):
            return False
        if isinstance(expected, dict):
            return set(actual) == set(expected) and all(
                GoldenPathActions._exact_json(actual[key], value)
                for key, value in expected.items()
            )
        if isinstance(expected, list):
            return len(actual) == len(expected) and all(
                GoldenPathActions._exact_json(left, right)
                for left, right in zip(actual, expected, strict=True)
            )
        return actual == expected

    def _validate_closed_receipt(
        self, lease: dict[str, Any], body: dict[str, Any]
    ) -> None:
        def invalid() -> None:
            raise ReceiptUnavailable(
                "closeout receipt does not match authoritative lease evidence"
            )

        top_keys = {
            "format_version",
            "kind",
            "lease_id",
            "candidate_digest",
            "command_digest",
            "fence_generation",
            "resource_identity",
            "lifecycle",
            "cleanup",
            "integrity",
            "preparation_proof",
        }
        if (
            not isinstance(body, dict)
            or set(body) != top_keys
            or not isinstance(body.get("preparation_proof"), str)
            or not _SHA256.fullmatch(body["preparation_proof"])
        ):
            invalid()
        expected = {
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
        }
        if any(
            not self._exact_json(body.get(key), value)
            for key, value in expected.items()
        ):
            invalid()

        cleanup = body.get("cleanup")
        cleanup_keys = {
            "job_termination_requested",
            "evidence_scope",
            "job_empty",
            "job_active_processes",
            "job_observed_at",
            "pid_absent",
            "pid_snapshot",
            "pid_observed_at",
            "declared_ports_absent",
            "declared_ports_snapshot",
            "ports_observed_at",
        }
        expected_cleanup = {
            "job_termination_requested": True,
            "evidence_scope": "point_in_time",
            "job_empty": True,
            "job_active_processes": 0,
            "pid_absent": True,
            "pid_snapshot": None,
            "declared_ports_absent": True,
            "declared_ports_snapshot": {
                str(port): [] for port in lease["declared_ports"]
            },
        }
        if (
            not isinstance(cleanup, dict)
            or set(cleanup) != cleanup_keys
            or any(
                not self._exact_json(cleanup.get(key), value)
                for key, value in expected_cleanup.items()
            )
        ):
            invalid()
        timestamps = [
            cleanup.get("job_observed_at"),
            cleanup.get("pid_observed_at"),
            cleanup.get("ports_observed_at"),
        ]
        parsed_timestamps = []
        try:
            for timestamp in timestamps:
                if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
                    invalid()
                parsed = datetime.fromisoformat(timestamp.removesuffix("Z") + "+00:00")
                if parsed.tzinfo != UTC:
                    invalid()
                parsed_timestamps.append(parsed)
        except (TypeError, ValueError) as exc:
            raise ReceiptUnavailable("closeout receipt timestamp is invalid") from exc
        if parsed_timestamps != sorted(parsed_timestamps):
            invalid()

        if not self.registry.verify_audit_chain():
            invalid()
        audit_events = self.registry.list_audit_events(lease["lease_id"])
        observations = self.registry.list_observations(lease["lease_id"])
        commitments = [
            (index, event)
            for index, event in enumerate(audit_events)
            if event.get("event_type") == "closeout.receipt_committed"
        ]
        if len(commitments) != 1 or commitments[0][0] != len(audit_events) - 1:
            invalid()
        commitment_index, commitment = commitments[0]
        if commitment_index < 1:
            invalid()
        predecessor = audit_events[commitment_index - 1]
        predecessor_payload = predecessor.get("payload")
        if (
            predecessor.get("event_type") != "lease.transitioned"
            or not isinstance(predecessor_payload, dict)
            or predecessor_payload.get("to_state") != "CLOSED"
        ):
            invalid()
        expected_commitment = {
            "receipt_digest": _receipt_digest(body),
            "fence_generation": lease["fence_generation"],
            "lease_digest": predecessor_payload.get("lease_digest"),
        }
        if not self._exact_json(commitment.get("payload"), expected_commitment):
            invalid()
        try:
            closed_at = datetime.fromisoformat(
                lease["updated_at"].removesuffix("Z") + "+00:00"
            )
            committed_at_text = commitment.get("occurred_at")
            if not isinstance(committed_at_text, str) or not committed_at_text.endswith("Z"):
                invalid()
            committed_at = datetime.fromisoformat(
                committed_at_text.removesuffix("Z") + "+00:00"
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise ReceiptUnavailable("receipt lifecycle timestamp is invalid") from exc
        if parsed_timestamps[0] < closed_at or parsed_timestamps[-1] > committed_at:
            invalid()

        integrity = body.get("integrity")
        expected_integrity = {
            "registry_audit_verified": True,
            "audit_events_digest": _digest(audit_events[:commitment_index]),
            "observations_digest": _digest(observations),
        }
        if not self._exact_json(integrity, expected_integrity):
            invalid()

    def _prepared_receipt_validator(self, control: dict[str, Any]):
        def validate(body: dict[str, Any]) -> None:
            proof = body.get("preparation_proof")
            if not isinstance(proof, str) or not _SHA256.fullmatch(proof):
                raise ReceiptUnavailable("uncommitted receipt preparation proof is invalid")
            unsigned = {key: value for key, value in body.items() if key != "preparation_proof"}
            expected = _receipt_preparation_proof(unsigned, control["ownership_token"])
            if not hmac.compare_digest(proof, expected):
                raise ReceiptUnavailable("uncommitted receipt preparation proof is invalid")

        return validate

    def _receipt_validator(self, lease: dict[str, Any]):
        def validate(body: dict[str, Any]) -> None:
            self._validate_closed_receipt(lease, body)

        return validate

    @staticmethod
    def _closed_result(lease: dict[str, Any], reference: dict[str, str]) -> dict[str, Any]:
        identity = lease["resource_identity"]
        return {
            "lease_id": lease["lease_id"], "state": "CLOSED",
            "pid": identity["pid"],
            "process_start_time": identity["process_start_time"],
            "containment_id": identity["containment_id"],
            "candidate_digest": lease["candidate_digest"],
            "cleanup_verified": True, **reference,
        }

    def _finalize_closed_receipt(
        self, lease: dict[str, Any], control: dict[str, Any]
    ) -> dict[str, Any]:
        if lease["state"] != "CLOSED":
            raise GoldenPathActionError(
                "receipt requires a CLOSED lease", code="INVALID_STATE"
            )
        validator = self._receipt_validator(lease)
        if control["release_state"] == "RELEASE_PENDING":
            expected_receipt = {
                "receipt_digest": control["receipt_digest"],
                "receipt_path": control["receipt_path"],
            }
            if None in expected_receipt.values():
                raise GoldenPathActionError(
                    "closed release tombstone has no receipt", code="EVIDENCE_BLOCKED"
                )
            try:
                with self.receipts.locked_reference(
                    lease["lease_id"], expected_receipt, validator=validator
                ):
                    self._finish_release(lease["lease_id"], control)
            except (
                OSError,
                ReceiptUnavailable,
                RegistryUnavailable,
                sqlite3.DatabaseError,
            ) as exc:
                raise GoldenPathActionError(
                    "closed release receipt could not be verified",
                    code="EVIDENCE_BLOCKED",
                ) from exc
            return self._closed_result(lease, expected_receipt)
        try:
            audit_events = self.registry.list_audit_events(lease["lease_id"])
            commitments = [
                event
                for event in audit_events
                if event.get("event_type") == "closeout.receipt_committed"
            ]
            if len(commitments) > 1:
                raise ReceiptUnavailable("multiple receipt commitments exist")
            if not commitments:
                self.receipts.discard_uncommitted_for_lease(
                    lease["lease_id"],
                    validator=self._prepared_receipt_validator(control),
                )
                existing_receipt = None
            else:
                existing_receipt = self.receipts.find_for_lease(
                    lease["lease_id"], validator=validator
                )
                if existing_receipt is None:
                    raise ReceiptUnavailable("committed closeout receipt is missing")
            if existing_receipt is not None:
                with self.receipts.locked_reference(
                    lease["lease_id"], existing_receipt, validator=validator
                ):
                    self.state.mark_release_pending(
                        lease["lease_id"], **existing_receipt
                    )
                    pending = {
                        **control,
                        "release_state": "RELEASE_PENDING",
                        **existing_receipt,
                    }
                    self._finish_release(lease["lease_id"], pending)
                return self._closed_result(lease, existing_receipt)
        except (
            OSError,
            ReceiptUnavailable,
            RegistryUnavailable,
            sqlite3.DatabaseError,
        ) as exc:
            raise GoldenPathActionError(
                "closed release receipt could not be verified",
                code="EVIDENCE_BLOCKED",
            ) from exc
        try:
            job_active_processes = self.runtime.active_process_count(
                control["containment_id"]
            )
            job_observed_at = _now()
        except (ContainmentNotOwned, RuntimeUnavailable) as exc:
            raise GoldenPathActionError(
                "receipt blocked because Job emptiness could not be observed",
                code="EVIDENCE_BLOCKED",
            ) from exc
        if job_active_processes != 0:
            raise GoldenPathActionError(
                "receipt blocked because the Job still has active processes",
                code="EVIDENCE_BLOCKED",
            )
        pid_snapshot = LocalProcessObserver().observe(control["pid"])
        pid_observed_at = _now()
        if pid_snapshot is not None:
            raise GoldenPathActionError(
                "receipt blocked because PID is still observable",
                code="EVIDENCE_BLOCKED",
            )
        listening = LocalPortObserver().listening_pids(lease["declared_ports"])
        ports_observed_at = _now()
        if any(listening.values()):
            raise GoldenPathActionError(
                "receipt blocked because a declared port is occupied",
                code="EVIDENCE_BLOCKED",
            )
        try:
            if not self.registry.verify_audit_chain():
                raise GoldenPathActionError(
                    "receipt blocked because audit integrity failed",
                    code="EVIDENCE_BLOCKED",
                )
            observations = self.registry.list_observations(lease["lease_id"])
            audit_events = self.registry.list_audit_events(lease["lease_id"])
        except (RegistryUnavailable, sqlite3.DatabaseError) as exc:
            raise GoldenPathActionError(
                "receipt blocked because registry evidence is unavailable",
                code="EVIDENCE_BLOCKED",
            ) from exc
        body = {
            "format_version": 1,
            "kind": "obveri.closeout.v1",
            "lease_id": lease["lease_id"],
            "candidate_digest": lease["candidate_digest"],
            "command_digest": lease["command_digest"],
            "fence_generation": lease["fence_generation"],
            "resource_identity": {
                "pid": lease["resource_identity"]["pid"],
                "process_start_time": lease["resource_identity"]["process_start_time"],
                "containment_id": lease["resource_identity"]["containment_id"],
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
                "job_active_processes": job_active_processes,
                "job_observed_at": job_observed_at,
                "pid_absent": True,
                "pid_snapshot": pid_snapshot,
                "pid_observed_at": pid_observed_at,
                "declared_ports_absent": True,
                "declared_ports_snapshot": listening,
                "ports_observed_at": ports_observed_at,
            },
            "integrity": {
                "registry_audit_verified": True,
                "audit_events_digest": _digest(audit_events),
                "observations_digest": _digest(observations),
            },
        }
        body["preparation_proof"] = _receipt_preparation_proof(
            body, control["ownership_token"]
        )
        try:
            receipt = self.receipts.write(body)
            self.registry.commit_closeout_receipt(
                lease["lease_id"], receipt_digest=receipt["receipt_digest"]
            )
            with self.receipts.locked_reference(
                lease["lease_id"], receipt, validator=validator
            ):
                self.state.mark_release_pending(lease["lease_id"], **receipt)
                pending = {**control, "release_state": "RELEASE_PENDING", **receipt}
                self._finish_release(lease["lease_id"], pending)
            if self._fault_hook is not None:
                self._fault_hook("receipt_commit", {"action": "closeout"})
        except (
            OSError,
            ReceiptUnavailable,
            RegistryUnavailable,
            sqlite3.DatabaseError,
        ) as exc:
            raise GoldenPathActionError(
                "closed release receipt could not be committed or verified",
                code="EVIDENCE_BLOCKED",
            ) from exc
        return self._closed_result(lease, receipt)

    def closeout(self, payload: dict[str, Any]) -> dict[str, Any]:
        if (
            not isinstance(payload, dict)
            or set(payload) != {"lease_id", "candidate_digest"}
            or not isinstance(payload["lease_id"], str)
            or not _ID.fullmatch(payload["lease_id"])
            or not isinstance(payload["candidate_digest"], str)
            or not _SHA256.fullmatch(payload["candidate_digest"])
        ):
            raise GoldenPathActionError(
                "closeout payload is invalid", code="INVALID_PAYLOAD"
            )
        try:
            lease = self.registry.get_lease(payload["lease_id"])
        except KeyError as exc:
            raise GoldenPathActionError(
                "lease authority is unavailable", code="AUTHORITY_UNAVAILABLE"
            ) from exc
        except (RegistryUnavailable, sqlite3.DatabaseError) as exc:
            raise GoldenPathActionError(
                "lease evidence authority could not be verified",
                code="EVIDENCE_BLOCKED",
            ) from exc
        if lease["candidate_digest"] != payload["candidate_digest"]:
            raise GoldenPathActionError(
                "candidate digest does not match the lease", code="CANDIDATE_MISMATCH"
            )
        if lease["state"] == "CLOSED":
            try:
                control = self.state.get_lease_control(payload["lease_id"])
            except BrokerStateUnavailable as exc:
                try:
                    receipt = self.receipts.find_for_lease(
                        lease["lease_id"],
                        validator=self._receipt_validator(lease),
                    )
                except (
                    OSError,
                    ReceiptUnavailable,
                    RegistryUnavailable,
                    sqlite3.DatabaseError,
                ) as receipt_error:
                    raise GoldenPathActionError(
                        "closed lease receipt could not be verified",
                        code="EVIDENCE_BLOCKED",
                    ) from receipt_error
                if receipt is None:
                    raise GoldenPathActionError(
                        "closed lease receipt is unavailable",
                        code="EVIDENCE_BLOCKED",
                    ) from exc
                return self._closed_result(lease, receipt)
            return self._finalize_closed_receipt(lease, control)
        lease, control = self._authority(payload["lease_id"])
        if control["release_state"] == "LOST":
            raise GoldenPathActionError(
                "lost containment authority cannot be used for closeout",
                code="AUTHORITY_UNAVAILABLE",
            )
        if lease["state"] == "ACTIVE":
            try:
                observed = self.runtime.observe(control["containment_id"])
            except ContainmentNotOwned as exc:
                raise GoldenPathActionError(
                    "owned containment handle is unavailable",
                    code="CONTAINMENT_UNAVAILABLE",
                ) from exc
            if not self._same_identity(observed, lease["resource_identity"]):
                raise GoldenPathActionError(
                    "runtime identity proof failed", code="IDENTITY_MISMATCH"
                )
            lease = self.registry.transition(
                lease["lease_id"],
                "DRAINING",
                reason="broker closeout began after exact containment proof",
                expected_generation=control["fence_generation"],
                ownership_token=control["ownership_token"],
            )
        elif lease["state"] not in {"DRAINING", "CLEANING", "CLEANUP_BLOCKED"}:
            raise GoldenPathActionError(
                "closeout requires an ACTIVE or recoverable cleanup lease",
                code="INVALID_STATE",
            )

        if lease["state"] in {"DRAINING", "CLEANUP_BLOCKED"}:
            lease = self.registry.transition(
                lease["lease_id"],
                "CLEANING",
                reason="broker began or retried owned containment cleanup",
                expected_generation=control["fence_generation"],
                ownership_token=control["ownership_token"],
            )

        cleanup_error: BaseException | None = None
        try:
            self.runtime.terminate(control["containment_id"], timeout=5.0)
            if LocalProcessObserver().observe(control["pid"]) is not None:
                raise GoldenPathActionError(
                    "process remained observable after job termination"
                )
            listening = LocalPortObserver().listening_pids(lease["declared_ports"])
            if any(listening.values()):
                raise GoldenPathActionError(
                    "declared port remained occupied after termination"
                )
        except BaseException as exc:  # noqa: BLE001 - compensation covers interruptions
            cleanup_error = exc

        if cleanup_error is not None:
            try:
                self.registry.transition(
                    lease["lease_id"],
                    "CLEANUP_BLOCKED",
                    reason="broker could not prove cleanup completion",
                    expected_generation=control["fence_generation"],
                    ownership_token=control["ownership_token"],
                )
            except BaseException as transition_error:
                raise GoldenPathActionError(
                    "cleanup failed and CLEANUP_BLOCKED could not be committed",
                    code="CLEANUP_BLOCKED",
                ) from transition_error
            raise GoldenPathActionError(
                "cleanup could not be proven complete", code="CLEANUP_BLOCKED"
            ) from cleanup_error

        closed = self.registry.transition(
            lease["lease_id"],
            "CLOSED",
            reason="job terminated and PID/declared-port absence verified",
            expected_generation=control["fence_generation"],
            ownership_token=control["ownership_token"],
        )
        return self._finalize_closed_receipt(closed, control)
