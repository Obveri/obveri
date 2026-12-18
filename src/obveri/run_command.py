"""Authoritative one-command Windows orchestration for ``obveri run``."""

from __future__ import annotations

import ctypes
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import socket
import stat
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from queue import Queue
from typing import Any, Callable, TextIO

from .broker_service import BrokerClient, BrokerService
from .candidate import CandidateChangedError, candidate_digest, git_worktree_root, repository_id
from .dev_tools import DevToolResolutionError, resolve_dev_command
from .ipc import IpcUnavailable
from .observer import LocalProcessObserver

_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")
_REPARSE = 0x400

# This is deliberately data, rather than a collection of ad-hoc exception
# branches.  It is the exhaustive v7 initialized-run failure vocabulary.
LIFECYCLE_ERRORS: dict[str, tuple[str, str, str, bool, bool | None]] = {
    "CANDIDATE_DRIFT": ("candidate", "policy_blocked", "candidate_drift", False, None),
    "PORT_OWNED_UNKNOWN": ("start", "policy_blocked", "port_owned_unknown", False, None),
    "START_POLICY_DENIED": ("start", "policy_blocked", "start_policy_denied", False, None),
    "BROKER_STARTUP_FAILED": ("broker", "runtime_failed", "broker_startup_failed", False, None),
    "START_RECONCILED_ABSENT": ("start", "evidence_blocked", "start_reconciled_absent", False, None),
    "START_RECONCILIATION_UNRESOLVED": ("start", "evidence_blocked", "start_reconciliation_unresolved", False, False),
    "POLL_AUTHORITY_UNAVAILABLE": ("poll", "evidence_blocked", "poll_authority_unavailable", True, False),
    "POLL_IDENTITY_MISMATCH": ("poll", "evidence_blocked", "identity_mismatch", True, False),
    "POLL_MISSING": ("poll", "evidence_blocked", "missing", True, False),
    "POLL_QUARANTINED": ("poll", "evidence_blocked", "quarantined", True, False),
    "CLOSEOUT_AUTHORITY_UNAVAILABLE": ("closeout", "evidence_blocked", "closeout_authority_unavailable", True, False),
    "CLOSEOUT_RECEIPT_INVALID": ("closeout", "evidence_blocked", "receipt_invalid", True, False),
    "POST_CLEANUP_OBSERVATION_FAILED": ("shutdown", "evidence_blocked", "post_cleanup_observation_failed", True, False),
    "INTERRUPT_BEFORE_START_UNRESOLVED": ("start", "evidence_blocked", "interrupt_start_unresolved", False, False),
    "INTERRUPT_CLEANUP_UNVERIFIED": ("closeout", "evidence_blocked", "interrupt_cleanup_unverified", True, False),
    "SHUTDOWN_UNVERIFIED_BEFORE_CHILD": ("shutdown", "runtime_failed", "shutdown_unverified_before_child", False, None),
    "SHUTDOWN_UNVERIFIED_AFTER_CHILD": ("shutdown", "evidence_blocked", "shutdown_unverified_after_child", True, False),
    "INTERNAL_ERROR_CANDIDATE": ("candidate", "runtime_failed", "unexpected_internal_error", False, None),
    "INTERNAL_ERROR_BROKER": ("broker", "runtime_failed", "unexpected_internal_error", False, None),
    "INTERNAL_ERROR_START": ("start", "runtime_failed", "unexpected_internal_error", False, None),
    "INTERNAL_ERROR_AFTER_CLEAN_CLOSE": ("shutdown", "runtime_failed", "internal_error_after_clean_close", True, True),
}

# Independent immutable contract used by validation.  Keeping this separate is
# deliberate: changing the transition table cannot make an invalid row valid.
_APPROVED_LIFECYCLE_ROWS = {
    "CANDIDATE_DRIFT": ("blocked", "candidate", "policy_blocked", "candidate_drift", False, None, "null", None, "stabilize_candidate", "retry_exact"),
    "PORT_OWNED_UNKNOWN": ("blocked", "start", "policy_blocked", "port_owned_unknown", False, None, "null", None, "release_declared_port", "free_declared_port"),
    "START_POLICY_DENIED": ("blocked", "start", "policy_blocked", "start_policy_denied", False, None, "null", None, "correct_invocation", "correct_input"),
    "BROKER_STARTUP_FAILED": ("failed", "broker", "runtime_failed", "broker_startup_failed", False, None, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "START_RECONCILED_ABSENT": ("blocked", "start", "evidence_blocked", "start_reconciled_absent", False, None, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "START_RECONCILIATION_UNRESOLVED": ("blocked", "start", "evidence_blocked", "start_reconciliation_unresolved", False, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "POLL_AUTHORITY_UNAVAILABLE": ("blocked", "poll", "evidence_blocked", "poll_authority_unavailable", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "POLL_IDENTITY_MISMATCH": ("blocked", "poll", "evidence_blocked", "identity_mismatch", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "POLL_MISSING": ("blocked", "poll", "evidence_blocked", "missing", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "POLL_QUARANTINED": ("blocked", "poll", "evidence_blocked", "quarantined", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "CLOSEOUT_AUTHORITY_UNAVAILABLE": ("blocked", "closeout", "evidence_blocked", "closeout_authority_unavailable", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "CLOSEOUT_RECEIPT_INVALID": ("blocked", "closeout", "evidence_blocked", "receipt_invalid", True, False, "path_allowed", None, "inspect_committed_receipt", "inspect_receipt"),
    "POST_CLEANUP_OBSERVATION_FAILED": ("blocked", "shutdown", "evidence_blocked", "post_cleanup_observation_failed", True, False, "required", "CLOSED", "preserve_and_escalate_evidence", "escalate_evidence"),
    "INTERRUPT_BEFORE_START_UNRESOLVED": ("blocked", "start", "evidence_blocked", "interrupt_start_unresolved", False, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "INTERRUPT_CLEANUP_UNVERIFIED": ("blocked", "closeout", "evidence_blocked", "interrupt_cleanup_unverified", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "SHUTDOWN_UNVERIFIED_BEFORE_CHILD": ("failed", "shutdown", "runtime_failed", "shutdown_unverified_before_child", False, None, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "SHUTDOWN_UNVERIFIED_AFTER_CHILD": ("blocked", "shutdown", "evidence_blocked", "shutdown_unverified_after_child", True, False, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "INTERNAL_ERROR_CANDIDATE": ("failed", "candidate", "runtime_failed", "unexpected_internal_error", False, None, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "INTERNAL_ERROR_BROKER": ("failed", "broker", "runtime_failed", "unexpected_internal_error", False, None, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "INTERNAL_ERROR_START": ("failed", "start", "runtime_failed", "unexpected_internal_error", False, None, "null", None, "preserve_and_escalate_evidence", "escalate_evidence"),
    "INTERNAL_ERROR_AFTER_CLEAN_CLOSE": ("failed", "shutdown", "runtime_failed", "internal_error_after_clean_close", True, True, "required", "CLOSED", "preserve_and_escalate_evidence", "escalate_evidence"),
}

PRECHECK_KEYS = frozenset({"schema_version", "diagnostic", "wrapper_pid", "invoked_at", "stage", "outcome", "termination_reason", "run_id", "result_jsonl", "error"})
ERROR_KEYS = frozenset({"code", "message", "remediation_key", "next_action"})
LOCATOR_KEYS = frozenset({"schema_version", "record_type", "wrapper_pid", "run_id", "lease_id", "phase", "invoked_at", "updated_at", "locator_path", "intended_run_directory", "intended_result_jsonl", "result_jsonl", "evidence_path", "receipt_path", "terminal_event", "error"})
INITIALIZATION_BLOCKED_KEYS = frozenset({"schema_version", "record_type", "wrapper_pid", "run_id", "lease_id", "occurred_at", "locator_path", "intended_run_directory", "intended_result_jsonl", "created_artifacts", "rollback", "stage", "outcome", "termination_reason", "error"})
ROLLBACK_KEYS = frozenset({"attempted", "removed", "retained"})
EVENT_KEYS = frozenset({"schema_version", "event", "wrapper_pid", "run_id", "locator_path", "result_jsonl", "invoked_at", "invoked_timezone_offset_minutes", "occurred_at", "active_at", "start_evidence_source", "start_latency_ms", "cleanup_observation_anchor_at", "stage", "outcome", "termination_reason", "lease_id", "pid", "process_start_time", "containment_id", "candidate_digest", "resolved_executable", "child_exit_code", "final_state", "cleanup_verified", "receipt_path", "receipt_digest", "repository_id", "client_id", "template_id", "workload_category", "concurrency_scenario_id", "cleanup_observation_schedule_seconds", "cleanup_observations", "error"})
OBSERVATION_KEYS = frozenset({"offset_seconds", "elapsed_ms", "observed_at", "pid_absent", "declared_ports_bindable"})
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_EVENT_ENUMS = {
    "event": {"initialized", "started", "completed", "blocked", "failed"},
    "stage": {"initialization", "candidate", "broker", "start", "poll", "closeout", "shutdown"},
    "outcome": {"initializing", "running", "child_exited", "interrupted", "policy_blocked", "evidence_blocked", "runtime_failed"},
}
_REMEDIATION = {
    "CANDIDATE_DRIFT": ("stabilize_candidate", "retry_exact"),
    "PORT_OWNED_UNKNOWN": ("release_declared_port", "free_declared_port"),
    "START_POLICY_DENIED": ("correct_invocation", "correct_input"),
    "CLOSEOUT_RECEIPT_INVALID": ("inspect_committed_receipt", "inspect_receipt"),
}
_PRECHECK_ROWS = {
    "PLATFORM_UNSUPPORTED": ("context", "policy_blocked", "platform_unsupported", "run_on_windows", "use_windows"),
    "CONTEXT_INVALID": ("context", "policy_blocked", "invalid_context", "correct_invocation", "correct_input"),
    "GIT_REQUIRED": ("context", "policy_blocked", "git_required", "correct_invocation", "correct_input"),
    "PORT_INVALID": ("context", "policy_blocked", "invalid_port", "correct_invocation", "correct_input"),
    "EXECUTABLE_UNSUPPORTED": ("context", "policy_blocked", "unsupported_executable", "correct_invocation", "correct_input"),
    "PATH_INVALID": ("path", "policy_blocked", "invalid_path", "correct_invocation", "correct_input"),
    "RESULT_COLLISION": ("path", "policy_blocked", "result_collision", "correct_invocation", "correct_input"),
    "LOCATOR_COLLISION": ("path", "policy_blocked", "locator_collision", "inspect_existing_locator", "inspect_locator"),
    "CANDIDATE_HASH_FAILED": ("candidate", "runtime_failed", "candidate_hash_failed", "preserve_and_escalate_evidence", "escalate_evidence"),
}
_WORKLOADS = {"short", "server", "nonzero", "interrupt", "concurrent"}
_SUPPORTED_BINARY_TYPES = frozenset({0, 6})  # SCS_32BIT_BINARY, SCS_64BIT_BINARY


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _valid_rfc3339(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _valid_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value:
        return False
    path = Path(value)
    if not path.is_absolute():
        return False
    try:
        return str(path.absolute()) == value and os.path.normpath(value) == value
    except (OSError, ValueError):
        return False


def _validate_error(error: Any) -> None:
    if type(error) is not dict or set(error) != ERROR_KEYS:
        raise ValueError("error shape is invalid")
    if not isinstance(error["code"], str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", error["code"]):
        raise ValueError("error code is invalid")
    if not isinstance(error["message"], str) or len(error["message"]) > 1024:
        raise ValueError("error message is invalid")
    if any(not isinstance(error[key], str) or not error[key] for key in ("remediation_key", "next_action")):
        raise ValueError("error remediation is invalid")
    if any(marker in error["message"].casefold() for marker in ("token=", "secret=", "password=", "auth=")):
        raise ValueError("error message contains sensitive material")


def _validate_event(value: dict[str, Any]) -> None:
    for key, choices in _EVENT_ENUMS.items():
        if value[key] not in choices:
            raise ValueError(f"event {key} is invalid")
    for key in ("invoked_at", "occurred_at"):
        if not _valid_timestamp(value[key]):
            raise ValueError(f"{key} is invalid")
    if value["active_at"] is not None and not _valid_timestamp(value["active_at"]):
        raise ValueError("active_at is invalid")
    if value["cleanup_observation_anchor_at"] is not None and not _valid_timestamp(value["cleanup_observation_anchor_at"]):
        raise ValueError("cleanup observation anchor is invalid")
    for key in ("run_id", "lease_id"):
        if not isinstance(value[key], str) or not _ID.fullmatch(value[key]):
            raise ValueError(f"{key} is invalid")
    for key in ("locator_path", "result_jsonl"):
        if not _valid_path(value[key]):
            raise ValueError(f"{key} is invalid")
    for key in ("client_id", "template_id", "concurrency_scenario_id"):
        if value[key] is not None and (not isinstance(value[key], str) or not _ID.fullmatch(value[key])):
            raise ValueError(f"{key} is invalid")
    workload = value["workload_category"]
    if workload is not None and workload not in _WORKLOADS:
        raise ValueError("workload category is invalid")
    if (workload == "concurrent") != (value["concurrency_scenario_id"] is not None):
        raise ValueError("concurrency metadata relationship is invalid")
    if type(value["invoked_timezone_offset_minutes"]) is not int or not -840 <= value["invoked_timezone_offset_minutes"] <= 840:
        raise ValueError("timezone offset is invalid")
    schedule = value["cleanup_observation_schedule_seconds"]
    if type(schedule) is not list or any(type(item) is not int for item in schedule) or schedule != sorted(set(schedule)) or any(not 0 <= item <= 60 for item in schedule):
        raise ValueError("cleanup schedule is invalid")
    repo = value["repository_id"]
    if not isinstance(repo, str) or not repo.startswith("sha256:") or not _SHA256.fullmatch(repo[7:]):
        raise ValueError("repository_id is invalid")
    if value["pid"] is not None and (type(value["pid"]) is not int or not 1 <= value["pid"] <= 0xFFFFFFFF):
        raise ValueError("pid is invalid")
    process_start_time = value["process_start_time"]
    if process_start_time is not None and not (
        (type(process_start_time) is int and process_start_time >= 0)
        or (isinstance(process_start_time, str) and bool(process_start_time))
    ):
        raise ValueError("process_start_time is invalid")
    containment_id = value["containment_id"]
    if containment_id is not None and (not isinstance(containment_id, str) or not containment_id or len(containment_id) > 1024):
        raise ValueError("containment_id is invalid")
    if value["child_exit_code"] is not None and (type(value["child_exit_code"]) is not int or not 0 <= value["child_exit_code"] <= 0xFFFFFFFF):
        raise ValueError("child exit code is invalid")
    for key in ("start_latency_ms",):
        number = value[key]
        if number is not None and (type(number) not in (int, float) or not math.isfinite(number) or number < 0):
            raise ValueError(f"{key} is invalid")
    candidate = value["candidate_digest"]
    if candidate is not None and (not isinstance(candidate, str) or not _SHA256.fullmatch(candidate)):
        raise ValueError("candidate digest is invalid")
    executable = value["resolved_executable"]
    if executable is not None and (not _valid_path(executable) or Path(executable).suffix.casefold() != ".exe"):
        raise ValueError("resolved executable is invalid")
    if value["start_evidence_source"] is not None and value["start_evidence_source"] not in {"direct", "reconciled"}:
        raise ValueError("start evidence source is invalid")
    if value["final_state"] not in {None, "CLOSED"} or type(value["cleanup_verified"]) not in {bool, type(None)}:
        raise ValueError("terminal scalar is invalid")
    if value["receipt_path"] is not None and not _valid_path(value["receipt_path"]):
        raise ValueError("receipt path is invalid")
    if value["receipt_digest"] is not None and (not isinstance(value["receipt_digest"], str) or not _SHA256.fullmatch(value["receipt_digest"])):
        raise ValueError("receipt digest is invalid")
    observations = value["cleanup_observations"]
    if observations is not None:
        if type(observations) is not list:
            raise ValueError("cleanup observations are invalid")
        offsets = []
        for observation in observations:
            if type(observation) is not dict or set(observation) != OBSERVATION_KEYS:
                raise ValueError("cleanup observation shape is invalid")
            offset, elapsed = observation["offset_seconds"], observation["elapsed_ms"]
            if type(offset) is not int or offset not in schedule or type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
                raise ValueError("cleanup observation value is invalid")
            if not _valid_timestamp(observation["observed_at"]) or type(observation["pid_absent"]) is not bool or type(observation["declared_ports_bindable"]) is not bool:
                raise ValueError("cleanup observation value is invalid")
            offsets.append(offset)
        if offsets != sorted(set(offsets)):
            raise ValueError("cleanup observation order is invalid")
    event = value["event"]
    started_fields = ("active_at", "start_evidence_source", "start_latency_ms", "pid", "process_start_time", "containment_id", "candidate_digest", "resolved_executable")
    terminal_fields = ("child_exit_code", "final_state", "cleanup_verified", "cleanup_observation_anchor_at", "cleanup_observations", "receipt_path", "receipt_digest", "error")
    if event == "initialized":
        if (value["stage"], value["outcome"], value["termination_reason"]) != ("initialization", "initializing", None) or any(value[key] is not None for key in (*started_fields, *terminal_fields)):
            raise ValueError("initialized state matrix is invalid")
        return
    if event == "started":
        if (value["stage"], value["outcome"], value["termination_reason"]) != ("start", "running", None) or any(value[key] is None for key in started_fields) or value["start_evidence_source"] not in {"direct", "reconciled"} or any(value[key] is not None for key in terminal_fields):
            raise ValueError("started state matrix is invalid")
        return

    cleanup = value["cleanup_verified"]
    if event == "completed":
        natural = (value["stage"], value["outcome"], value["termination_reason"]) == ("shutdown", "child_exited", "natural_exit") and value["child_exit_code"] is not None
        interrupted = (value["stage"], value["outcome"], value["termination_reason"]) == ("shutdown", "interrupted", "user_interrupt") and value["child_exit_code"] is None
        if not (natural or interrupted) or any(value[key] is None for key in started_fields) or value["error"] is not None or cleanup is not True:
            raise ValueError("completed state matrix is invalid")
    else:
        error = value["error"]
        if error is None or error["code"] not in _APPROVED_LIFECYCLE_ROWS:
            raise ValueError("terminal error code is invalid")
        row = _APPROVED_LIFECYCLE_ROWS[error["code"]]
        expected_event, stage, outcome, reason, started, expected_cleanup, receipt_mode, final_state, remediation, action = row
        if (event, value["stage"], value["outcome"], value["termination_reason"], cleanup, value["final_state"]) != (expected_event, stage, outcome, reason, expected_cleanup, final_state):
            raise ValueError("terminal lifecycle matrix is invalid")
        if (error["remediation_key"], error["next_action"]) != (remediation, action) or value["child_exit_code"] is not None:
            raise ValueError("terminal remediation matrix is invalid")
        if any((value[key] is None) == started for key in started_fields):
            raise ValueError("terminal started requirement is invalid")
        if receipt_mode == "null" and (value["receipt_path"] is not None or value["receipt_digest"] is not None):
            raise ValueError("terminal receipt nullability is invalid")
        if receipt_mode == "path_allowed" and value["receipt_digest"] is not None:
            raise ValueError("invalid-receipt digest must be null")
        if receipt_mode == "required" and (not _valid_path(value["receipt_path"]) or not isinstance(value["receipt_digest"], str) or not _SHA256.fullmatch(value["receipt_digest"])):
            raise ValueError("terminal receipt is required")
    if cleanup is True:
        if value["final_state"] != "CLOSED" or not _valid_path(value["receipt_path"]) or not isinstance(value["receipt_digest"], str) or not _SHA256.fullmatch(value["receipt_digest"]):
            raise ValueError("verified cleanup requires receipt evidence")
        if value["cleanup_observation_anchor_at"] is None or observations is None or [o["offset_seconds"] for o in observations] != schedule:
            raise ValueError("verified cleanup evidence is incomplete")
        if any(not (o["pid_absent"] and o["declared_ports_bindable"] and o["offset_seconds"] * 1000 <= o["elapsed_ms"] <= o["offset_seconds"] * 1000 + 1000) for o in observations):
            raise ValueError("verified cleanup observation failed")
    elif cleanup is None:
        if value["cleanup_observation_anchor_at"] is not None or observations is not None:
            raise ValueError("cleanup-null evidence must be null")
    else:
        if observations is None:
            raise ValueError("cleanup-false observations must be an array")
        if value["cleanup_observation_anchor_at"] is None and observations:
            raise ValueError("cleanup observations require an anchor")
        complete_success = (
            value["cleanup_observation_anchor_at"] is not None
            and [o["offset_seconds"] for o in observations] == schedule
            and all(o["pid_absent"] and o["declared_ports_bindable"] and
                    o["offset_seconds"] * 1000 <= o["elapsed_ms"] <= o["offset_seconds"] * 1000 + 1000
                    for o in observations)
        )
        if complete_success:
            raise ValueError("cleanup-false evidence cannot prove successful cleanup")
    if value["error"] is not None:
        _validate_error(value["error"])


def validate_run_document(kind: str, value: dict[str, Any]) -> None:
    """Reject extensions at every v7 object boundary (JSON Schema additionalProperties=false)."""
    expected = {"precheck": PRECHECK_KEYS, "locator": LOCATOR_KEYS, "initialization_blocked": INITIALIZATION_BLOCKED_KEYS, "event": EVENT_KEYS}[kind]
    if type(value) is not dict or set(value) != expected:
        raise ValueError(f"{kind} document shape is invalid")
    if type(value.get("wrapper_pid")) is not int or not 1 <= value["wrapper_pid"] <= 0xFFFFFFFF:
        raise ValueError("wrapper_pid is invalid")
    error = value.get("error")
    if error is not None:
        _validate_error(error)
    if value.get("schema_version") != 1:
        raise ValueError("schema_version is invalid")
    for timestamp_key in ({"precheck": ("invoked_at",), "locator": ("invoked_at", "updated_at"), "initialization_blocked": ("occurred_at",), "event": ()}[kind]):
        if not _valid_timestamp(value[timestamp_key]):
            raise ValueError(f"{timestamp_key} is invalid")
    if kind == "precheck":
        if value["diagnostic"] != "preflight_blocked" or value["run_id"] is not None or value["result_jsonl"] is not None or error is None:
            raise ValueError("precheck nullability is invalid")
        row = _PRECHECK_ROWS.get(error["code"])
        if row is None:
            raise ValueError("precheck error code is invalid")
        stage, outcome, reason, remediation, action = row
        if (value["stage"], value["outcome"], value["termination_reason"], error["remediation_key"], error["next_action"]) != (stage, outcome, reason, remediation, action):
            raise ValueError("precheck remediation matrix is invalid")
    if kind == "locator":
        if value["record_type"] != "obveri_run_locator" or value["phase"] not in {"initializing", "initialized", "initialization_blocked", "terminal"}:
            raise ValueError("locator state is invalid")
        for key in ("run_id", "lease_id"):
            if not isinstance(value[key], str) or not _ID.fullmatch(value[key]):
                raise ValueError(f"locator {key} is invalid")
        for key in ("locator_path", "intended_run_directory", "intended_result_jsonl", "evidence_path"):
            if not _valid_path(value[key]):
                raise ValueError(f"{key} is invalid")
        if value["result_jsonl"] is not None and not _valid_path(value["result_jsonl"]):
            raise ValueError("locator result path is invalid")
        if value["receipt_path"] is not None and not _valid_path(value["receipt_path"]):
            raise ValueError("locator receipt path is invalid")
        phase = value["phase"]
        if datetime.fromisoformat(value["updated_at"][:-1] + "+00:00") < datetime.fromisoformat(value["invoked_at"][:-1] + "+00:00"):
            raise ValueError("locator timestamps are out of order")
        if phase == "initializing":
            if value["evidence_path"] != value["locator_path"] or any(value[key] is not None for key in ("result_jsonl", "receipt_path", "terminal_event", "error")):
                raise ValueError("initializing locator nullability is invalid")
        elif phase == "initialized":
            if value["result_jsonl"] != value["intended_result_jsonl"] or value["evidence_path"] != value["result_jsonl"] or any(value[key] is not None for key in ("receipt_path", "terminal_event", "error")):
                raise ValueError("initialized locator state is invalid")
        elif phase == "initialization_blocked":
            expected_error = _error("INITIALIZATION_BLOCKED", "run initialization failed; preserve authoritative evidence", "preserve_and_escalate_evidence", "escalate_evidence")
            if value["terminal_event"] != "initialization_blocked" or error != expected_error or any(value[key] is not None for key in ("result_jsonl", "receipt_path")):
                raise ValueError("blocked locator state is invalid")
        else:
            terminal = value["terminal_event"]
            if value["result_jsonl"] != value["intended_result_jsonl"] or value["evidence_path"] != value["result_jsonl"] or terminal not in {"completed", "blocked", "failed"}:
                raise ValueError("terminal locator state is invalid")
            if terminal == "completed" and (value["receipt_path"] is None or error is not None):
                raise ValueError("completed locator state is invalid")
            if terminal in {"blocked", "failed"}:
                if error is None or error["code"] not in _APPROVED_LIFECYCLE_ROWS or _APPROVED_LIFECYCLE_ROWS[error["code"]][0] != terminal:
                    raise ValueError("failed locator error is required")
                row = _APPROVED_LIFECYCLE_ROWS[error["code"]]
                if (error["remediation_key"], error["next_action"]) != (row[8], row[9]):
                    raise ValueError("locator remediation matrix is invalid")
                receipt_mode = row[6]
                if receipt_mode == "required" and value["receipt_path"] is None:
                    raise ValueError("locator receipt is required")
                if receipt_mode == "null" and value["receipt_path"] is not None:
                    raise ValueError("locator receipt must be null")
    if kind == "initialization_blocked":
        rollback = value.get("rollback")
        if type(rollback) is not dict or set(rollback) != ROLLBACK_KEYS:
            raise ValueError("rollback shape is invalid")
        if (value["record_type"], value["stage"], value["outcome"], value["termination_reason"]) != ("obveri_initialization_blocked", "initialization", "evidence_blocked", "initialization_failed") or error is None or error != _error("INITIALIZATION_BLOCKED", "run initialization failed; preserve authoritative evidence", "preserve_and_escalate_evidence", "escalate_evidence"):
            raise ValueError("initialization-blocked matrix is invalid")
        for key in ("run_id", "lease_id"):
            if not isinstance(value[key], str) or not _ID.fullmatch(value[key]):
                raise ValueError("initialization-blocked ID is invalid")
        for key in ("locator_path", "intended_run_directory", "intended_result_jsonl"):
            if not _valid_path(value[key]):
                raise ValueError("initialization-blocked path is invalid")
        for key in ("created_artifacts",):
            if type(value[key]) is not list or value[key] != sorted(set(value[key])) or any(not _valid_path(path) for path in value[key]):
                raise ValueError("initialization-blocked artifacts are invalid")
        if type(rollback["attempted"]) is not bool or any(type(rollback[key]) is not list or rollback[key] != sorted(set(rollback[key])) or any(not _valid_path(path) for path in rollback[key]) for key in ("removed", "retained")):
            raise ValueError("rollback evidence is invalid")
        created_set = set(value["created_artifacts"])
        removed_set, retained_set = set(rollback["removed"]), set(rollback["retained"])
        if removed_set & retained_set or not (removed_set | retained_set) <= created_set:
            raise ValueError("rollback artifact relationship is invalid")
        if rollback["attempted"] is False and (removed_set or retained_set):
            raise ValueError("unattempted rollback cannot have results")
    if kind == "event":
        _validate_event(value)


class LifecycleFault(RuntimeError):
    def __init__(self, code: str):
        if code not in LIFECYCLE_ERRORS:
            raise ValueError("invalid lifecycle fault")
        super().__init__(code)
        self.code = code


class RunBlocked(RuntimeError):
    def __init__(self, code: str, stage: str, reason: str, message: str, *, policy: bool = True):
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.reason = reason
        self.policy = policy


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any, *, newline: bool = False) -> bytes:
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return raw + (b"\n" if newline else b"")


def _redacted(message: object) -> str:
    # Errors are deliberately fixed/short and never interpolate environment,
    # command arguments, credentials, tokens, or native exception details.
    text = str(message)[:1024]
    lowered = text.casefold()
    if any(word in lowered for word in ("token=", "secret=", "password=", "auth=")):
        return "operation blocked; sensitive details redacted"
    return text


def _error(code: str, message: str, remediation: str, action: str) -> dict[str, str]:
    return {"code": code, "message": _redacted(message), "remediation_key": remediation, "next_action": action}


def _emit(prefix: str, value: dict[str, Any], stream: TextIO) -> None:
    stream.write(prefix + "\t" + _canonical(value).decode("utf-8") + "\n")
    stream.flush()


def _precheck(block: RunBlocked, invoked_at: str) -> dict[str, Any]:
    mapping = {
        "PLATFORM_UNSUPPORTED": ("run_on_windows", "use_windows"),
        "LOCATOR_COLLISION": ("inspect_existing_locator", "inspect_locator"),
        "CANDIDATE_HASH_FAILED": ("preserve_and_escalate_evidence", "escalate_evidence"),
    }
    remediation, action = mapping.get(block.code, ("correct_invocation", "correct_input"))
    value = {
        "schema_version": 1,
        "diagnostic": "preflight_blocked",
        "wrapper_pid": os.getpid(),
        "invoked_at": invoked_at,
        "stage": block.stage,
        "outcome": "policy_blocked" if block.policy else "runtime_failed",
        "termination_reason": block.reason,
        "run_id": None,
        "result_jsonl": None,
        "error": _error(block.code, str(block), remediation, action),
    }
    validate_run_document("precheck", value)
    return value


def _validate_label(value: str | None, name: str, *, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or value[0] not in _ID_CHARS or any(ch not in _ID_CHARS for ch in value):
        raise RunBlocked("CONTEXT_INVALID", "context", "invalid_context", f"{name} is invalid")
    return value


def _schedule(value: str) -> list[int]:
    try:
        values = [int(item) for item in value.split(",")]
    except (AttributeError, ValueError) as exc:
        raise RunBlocked("CONTEXT_INVALID", "context", "invalid_context", "cleanup observation schedule is invalid") from exc
    if not values or values != sorted(set(values)) or any(number < 0 or number > 60 for number in values):
        raise RunBlocked("CONTEXT_INVALID", "context", "invalid_context", "cleanup observation schedule is invalid")
    return values


def _direct(path: Path, *, kind: str) -> None:
    current = path
    while True:
        if current.exists() or current.is_symlink():
            value = current.lstat()
            if stat.S_ISLNK(value.st_mode) or getattr(value, "st_file_attributes", 0) & _REPARSE:
                raise RunBlocked("PATH_INVALID", "path", "invalid_path", f"{kind} crosses a reparse point")
        if current.parent == current:
            return
        current = current.parent


def _inside(left: Path, right: Path) -> bool:
    try:
        left.relative_to(right)
        return True
    except ValueError:
        return False


def _separate(left: Path, right: Path, message: str) -> None:
    if left == right or _inside(left, right) or _inside(right, left):
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", message)
    if left.exists() and right.exists():
        try:
            if os.path.samefile(left, right):
                raise RunBlocked("PATH_INVALID", "path", "invalid_path", message)
        except OSError as exc:
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", message) from exc


def _fixed_local(path: Path, name: str) -> None:
    if os.name != "nt":
        return
    text = str(path)
    if text.startswith("\\\\"):
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", f"{name} must not use UNC storage")
    root = Path(path.anchor)
    drive_type = ctypes.windll.kernel32.GetDriveTypeW(str(root))
    if drive_type != 3:  # DRIVE_FIXED; mapped/network/removable storage is excluded.
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", f"{name} must use a fixed local volume")


def _absolute(value: str | None, default: Path, name: str, *, parent_required: bool) -> Path:
    path = default if value is None else Path(value)
    if not path.is_absolute() or "\x00" in str(path):
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", f"{name} must be absolute")
    try:
        if path.exists():
            path = path.resolve(strict=True)
        elif parent_required:
            path = path.parent.resolve(strict=True) / path.name
        else:
            path = path.absolute()
    except OSError as exc:
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", f"{name} parent is unavailable") from exc
    _fixed_local(path, name)
    _direct(path, kind=name)
    parent = path.parent
    if parent_required and (not parent.exists() or not parent.is_dir()):
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", f"{name} parent must already exist")
    if path.exists():
        if name == "registry" and not path.is_file():
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "registry must be a file")
        if name == "runtime root" and not path.is_dir():
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "runtime root must be a directory")
        if name == "result JSONL" and not path.is_file():
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "result must be a file")
    return path


def _resolve_executable(argv: list[str]) -> Path:
    if not argv or not argv[0] or "\x00" in argv[0]:
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "COMMAND must begin with a direct Windows .exe executable")
    located = shutil.which(argv[0]) if not Path(argv[0]).is_absolute() else argv[0]
    if located is None:
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "direct executable was not found")
    path = Path(located)
    if path.suffix.casefold() != ".exe":
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "COMMAND must begin with a direct Windows .exe executable")
    try:
        value = path.lstat()
        canonical = path.resolve(strict=True)
    except OSError as exc:
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "direct executable is unavailable") from exc
    if not stat.S_ISREG(value.st_mode) or getattr(value, "st_file_attributes", 0) & _REPARSE:
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "direct executable must be a non-reparse regular file")
    binary_type = ctypes.c_ulong()
    if not ctypes.windll.kernel32.GetBinaryTypeW(str(canonical), ctypes.byref(binary_type)):
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "direct executable is not a supported Windows image")
    if int(binary_type.value) not in _SUPPORTED_BINARY_TYPES:
        raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "direct executable image type is unsupported")
    return canonical


def _enable_wrapper_ctrl_c() -> None:
    """CREATE_NEW_PROCESS_GROUP starts with Ctrl+C disabled; re-enable it."""
    if not ctypes.windll.kernel32.SetConsoleCtrlHandler(None, False):
        raise RunBlocked("CONTEXT_INVALID", "context", "invalid_context", "wrapper Ctrl+C handler could not be enabled", policy=False)


def _fsync_parent(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _exclusive_json(path: Path, body: dict[str, Any], *, parent_token: tuple[int, int, int, int] | None = None) -> tuple[int, int, int, int]:
    if parent_token is not None:
        _require_owned(path.parent, parent_token)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(_canonical(body, newline=True))
        stream.flush()
        os.fsync(stream.fileno())
    if parent_token is not None:
        _require_owned(path.parent, parent_token)
    token = _ownership_token(path)
    _direct(path, kind="created evidence")
    _fsync_parent(path.parent)
    return token


def _replace_json(path: Path, body: dict[str, Any], *, expected_token: tuple[int, int, int, int] | None = None, parent_token: tuple[int, int, int, int] | None = None) -> tuple[int, int, int, int]:
    if expected_token is not None:
        _require_owned(path, expected_token, "authoritative evidence was replaced")
    if parent_token is not None:
        _require_owned(path.parent, parent_token)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        _exclusive_json(temporary, body, parent_token=parent_token)
        if expected_token is not None:
            _require_owned(path, expected_token, "authoritative evidence was replaced")
        os.replace(temporary, path)
        if parent_token is not None:
            _require_owned(path.parent, parent_token)
        token = _ownership_token(path)
        _direct(path, kind="authoritative evidence")
        _fsync_parent(path.parent)
        return token
    finally:
        temporary.unlink(missing_ok=True)


def _creation_identity(value: os.stat_result) -> int:
    if os.name != "nt":
        return 0
    # Python 3.12+ exposes Windows creation time explicitly.  In Python 3.14,
    # st_ctime_ns from fstat may be metadata-change time while Path.stat still
    # reports the legacy creation time, so the two views of one open file no
    # longer compare equal after an append.
    return getattr(value, "st_birthtime_ns", value.st_ctime_ns)


def _append_event(path: Path, event: dict[str, Any], *, expected_token: tuple[int, int, int, int]) -> None:
    validate_run_document("event", event)
    _require_owned(path, expected_token, "result stream was replaced")
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        before = os.fstat(descriptor)
        creation_identity = _creation_identity(before)
        if (before.st_dev, before.st_ino, before.st_mode, creation_identity) != expected_token:
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "result stream was replaced")
        with os.fdopen(descriptor, "ab", buffering=0, closefd=False) as stream:
            stream.write(_canonical(event, newline=True))
            os.fsync(stream.fileno())
        _require_owned(path, expected_token, "result stream was replaced")
    finally:
        os.close(descriptor)


def _terminal_row_state(path: Path, terminal: dict[str, Any]) -> str:
    """Return absent/exact/invalid without treating a partial row as evidence."""
    try:
        raw = path.read_bytes()
        if not raw.endswith(b"\n"):
            return "invalid"
        rows = [json.loads(line) for line in raw.splitlines()]
        if any(type(row) is not dict for row in rows):
            return "invalid"
    except (OSError, UnicodeError, json.JSONDecodeError):
        return "invalid"
    terminals = [row for row in rows if row.get("event") in {"completed", "blocked", "failed"}]
    if not terminals:
        return "absent"
    return "exact" if len(terminals) == 1 and terminals[0] == terminal and rows[-1] == terminal else "invalid"


def _persist_terminal(
    *, result: Path, terminal: dict[str, Any], result_token: tuple[int, int, int, int],
    locator: Path, locator_token: tuple[int, int, int, int], locator_parent_token: tuple[int, int, int, int],
) -> tuple[bool, tuple[int, int, int, int]]:
    """Durably commit exactly one terminal row and then its terminal locator."""
    try:
        validate_run_document("event", terminal)
    except (SystemExit, GeneratorExit):
        raise
    except BaseException:
        return False, locator_token
    state = _terminal_row_state(result, terminal)
    for _ in range(2):
        if state == "invalid":
            return False, locator_token
        if state == "absent":
            try:
                _append_event(result, terminal, expected_token=result_token)
            except (SystemExit, GeneratorExit):
                raise
            except BaseException:
                state = _terminal_row_state(result, terminal)
                continue
            state = "exact"
        try:
            descriptor = os.open(result, os.O_RDWR)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            _require_owned(result, result_token, "result stream was replaced")
            break
        except (SystemExit, GeneratorExit):
            raise
        except BaseException:
            state = _terminal_row_state(result, terminal)
    else:
        return False, locator_token

    for _ in range(2):
        try:
            current = json.loads(locator.read_text(encoding="utf-8"))
            if current.get("phase") == "terminal":
                if (current.get("terminal_event"), current.get("error"), current.get("receipt_path")) != (
                    terminal["event"], terminal["error"], terminal["receipt_path"],
                ):
                    return False, locator_token
                _fsync_parent(locator.parent)
                return True, _ownership_token(locator)
            if current.get("phase") != "initialized":
                return False, locator_token
            current.update(
                phase="terminal", updated_at=_now(), evidence_path=str(result),
                receipt_path=terminal["receipt_path"], terminal_event=terminal["event"], error=terminal["error"],
            )
            validate_run_document("locator", current)
            locator_token = _replace_json(
                locator, current, expected_token=locator_token, parent_token=locator_parent_token,
            )
            return True, locator_token
        except (SystemExit, GeneratorExit):
            raise
        except BaseException:
            try:
                locator_token = _ownership_token(locator)
            except OSError:
                return False, locator_token
    return False, locator_token


def _ownership_token(path: Path) -> tuple[int, int, int, int]:
    value = path.stat(follow_symlinks=False)
    creation_identity = _creation_identity(value)
    return (value.st_dev, value.st_ino, value.st_mode, creation_identity)


def _path_use_hook(label: str) -> None:
    """No-op fault seam for deterministic substitution-race tests."""


@dataclass
class _PathBindings:
    """Identity-bind every existing authoritative leaf and ancestor."""

    tokens: dict[Path, tuple[int, int, int, int]]

    @classmethod
    def capture(cls, paths: list[Path]) -> "_PathBindings":
        tokens: dict[Path, tuple[int, int, int, int]] = {}
        for leaf in paths:
            current = leaf
            while True:
                if current.exists():
                    _direct(current, kind="authoritative path")
                    tokens[current] = _ownership_token(current)
                if current.parent == current:
                    break
                current = current.parent
        return cls(tokens)

    def require(self, label: str, *paths: Path) -> None:
        _path_use_hook(label)
        checked: set[Path] = set()
        for leaf in paths:
            current = leaf
            while True:
                if current in self.tokens and current not in checked:
                    _require_owned(current, self.tokens[current], "authoritative path was replaced after preflight")
                    checked.add(current)
                if current.parent == current:
                    break
                current = current.parent

    def bind(self, path: Path) -> tuple[int, int, int, int]:
        token = _ownership_token(path)
        self.tokens[path] = token
        return token


def _still_owned(path: Path, token: tuple[int, int, int, int]) -> bool:
    try:
        return _ownership_token(path) == token
    except OSError:
        return False


def _require_owned(path: Path, token: tuple[int, int, int, int], message: str = "storage parent changed during initialization") -> None:
    if not _still_owned(path, token):
        raise RunBlocked("PATH_INVALID", "path", "invalid_path", message)
    _direct(path, kind="storage parent")


def _record_initialization_blocked(*, locator: Path, context: dict[str, Any], created: list[Path], owned: dict[Path, tuple[int, int, int, int]]) -> None:
    """Persist evidence and roll back only leaves still bearing our token."""
    run_dir = Path(context["run_dir"])
    result = Path(context["result"])
    evidence = run_dir / "initialization-blocked.v1.json"
    removed: list[str] = []
    retained: list[str] = []
    for path in reversed(created):
        if path in {locator, run_dir}:
            continue
        token = owned.get(path)
        if token is None or not _still_owned(path, token):
            retained.append(str(path))
            continue
        try:
            path.rmdir() if path.is_dir() else path.unlink()
            removed.append(str(path))
        except OSError:
            retained.append(str(path))
    error = _error("INITIALIZATION_BLOCKED", "run initialization failed; preserve authoritative evidence", "preserve_and_escalate_evidence", "escalate_evidence")
    evidence_path = locator
    run_token = owned.get(run_dir)
    if run_token is not None and run_dir.is_dir() and _still_owned(run_dir, run_token):
        body = {
            "schema_version": 1, "record_type": "obveri_initialization_blocked", "wrapper_pid": os.getpid(),
            "run_id": context["run_id"], "lease_id": context["lease_id"], "occurred_at": _now(),
            "locator_path": str(locator), "intended_run_directory": str(run_dir), "intended_result_jsonl": str(result),
            "created_artifacts": sorted({str(path) for path in created}),
            "rollback": {"attempted": True, "removed": sorted(set(removed)), "retained": sorted(set(retained))},
            "stage": "initialization", "outcome": "evidence_blocked", "termination_reason": "initialization_failed", "error": error,
        }
        validate_run_document("initialization_blocked", body)
        try:
            evidence_token = _exclusive_json(evidence, body, parent_token=run_token)
            owned[evidence] = evidence_token
            evidence_path = evidence
        except OSError:
            pass
    locator_body = {
        "schema_version": 1, "record_type": "obveri_run_locator", "wrapper_pid": os.getpid(),
        "run_id": context["run_id"], "lease_id": context["lease_id"], "phase": "initialization_blocked",
        "invoked_at": context["invoked_at"], "updated_at": _now(), "locator_path": str(locator),
        "intended_run_directory": str(run_dir), "intended_result_jsonl": str(result), "result_jsonl": None,
        "evidence_path": str(evidence_path), "receipt_path": None, "terminal_event": "initialization_blocked", "error": error,
    }
    validate_run_document("locator", locator_body)
    locator_token = owned.get(locator)
    parent_token = _ownership_token(locator.parent)
    owned[locator] = _replace_json(locator, locator_body, expected_token=locator_token, parent_token=parent_token)


def _ports_bindable(ports: list[int]) -> bool:
    sockets: list[socket.socket] = []
    try:
        for port in ports:
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            probe.bind(("127.0.0.1", port))
            sockets.append(probe)
        return True
    except OSError:
        return False
    finally:
        for probe in sockets:
            probe.close()


def _collect_cleanup_observations(
    pid: int,
    ports: list[int],
    schedule: list[int],
    *,
    interrupt_seen: list[bool] | None = None,
) -> tuple[str, list[dict[str, Any]], bool]:
    """Attempt the exact schedule and retain every completed observation."""
    anchor = time.monotonic()
    anchor_at = _now()
    observer = LocalProcessObserver()
    observations: list[dict[str, Any]] = []
    failed = False
    for offset in schedule:
        try:
            remaining = anchor + offset - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            elapsed = round((time.monotonic() - anchor) * 1000, 3)
            observations.append({
                "offset_seconds": offset, "elapsed_ms": elapsed, "observed_at": _now(),
                "pid_absent": observer.observe(pid) is None,
                "declared_ports_bindable": _ports_bindable(ports),
            })
        except BaseException as exc:
            if isinstance(exc, (SystemExit, GeneratorExit)):
                raise
            if isinstance(exc, KeyboardInterrupt) and interrupt_seen is not None:
                interrupt_seen[:] = [True]
            failed = True
            break
    complete = not failed and len(observations) == len(schedule) and all(
        observation["pid_absent"] and observation["declared_ports_bindable"]
        and observation["offset_seconds"] * 1000 <= observation["elapsed_ms"] <= observation["offset_seconds"] * 1000 + 1000
        for observation in observations
    )
    return anchor_at, observations, complete


def _event_base(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1, "event": None, "wrapper_pid": os.getpid(),
        "run_id": context["run_id"], "locator_path": str(context["locator"]),
        "result_jsonl": str(context["result"]), "invoked_at": context["invoked_at"],
        "invoked_timezone_offset_minutes": context["timezone_offset"], "occurred_at": _now(),
        "active_at": context.get("active_at"), "start_evidence_source": context.get("start_source"),
        "start_latency_ms": context.get("start_latency_ms"), "cleanup_observation_anchor_at": context.get("anchor_at"),
        "stage": None, "outcome": None, "termination_reason": None,
        "lease_id": context["lease_id"], "pid": context.get("pid"),
        "process_start_time": context.get("identity", {}).get("process_start_time"),
        "containment_id": context.get("identity", {}).get("containment_id"),
        "candidate_digest": context.get("candidate"), "resolved_executable": context.get("executable"),
        "child_exit_code": None, "final_state": None, "cleanup_verified": None,
        "receipt_path": None, "receipt_digest": None, "repository_id": context["repository_id"],
        "client_id": context["client_id"], "template_id": context["template_id"],
        "workload_category": context["workload_category"], "concurrency_scenario_id": context["concurrency_scenario"],
        "cleanup_observation_schedule_seconds": context["schedule"], "cleanup_observations": None, "error": None,
    }


def verify_committed_receipt(
    closeout: dict[str, Any], *, lease_id: str, candidate: str,
    identity: dict[str, Any], receipts_directory: Path,
    directory_token: tuple[int, int, int, int] | None = None,
) -> dict[str, Any]:
    """Independently verify the exact committed receipt and its storage binding."""
    response_keys = {"lease_id", "state", "pid", "process_start_time", "containment_id", "candidate_digest", "cleanup_verified", "receipt_digest", "receipt_path"}
    if type(closeout) is not dict or set(closeout) != response_keys:
        raise ValueError("closeout shape is invalid")
    if (closeout["lease_id"], closeout["state"], closeout["candidate_digest"], closeout["cleanup_verified"]) != (lease_id, "CLOSED", candidate, True):
        raise ValueError("closeout is not exact CLOSED evidence")
    if any(closeout.get(key) != identity.get(key) for key in ("pid", "process_start_time", "containment_id")):
        raise ValueError("closeout identity is invalid")
    digest, path_text = closeout["receipt_digest"], closeout["receipt_path"]
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest) or not _valid_path(path_text):
        raise ValueError("receipt reference is invalid")
    directory = receipts_directory.absolute()
    _direct(directory, kind="receipt directory")
    if not directory.is_dir() or (directory_token is not None and not _still_owned(directory, directory_token)):
        raise ValueError("receipt directory was replaced")
    path = Path(path_text).absolute()
    if path.parent != directory or path.name != f"sha256-{digest}.json":
        raise ValueError("receipt path is outside the re-attested broker receipt directory")
    _direct(path, kind="receipt")
    try:
        raw = path.read_bytes()
        body = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("receipt is unavailable or invalid") from exc
    if hashlib.sha256(raw).hexdigest() != digest or _canonical(body, newline=True) != raw:
        raise ValueError("receipt digest or canonical body is invalid")
    top_keys = {"format_version", "kind", "lease_id", "candidate_digest", "command_digest", "fence_generation", "resource_identity", "lifecycle", "cleanup", "integrity", "preparation_proof"}
    identity_keys = {"pid", "process_start_time", "containment_id"}
    lifecycle_keys = {"created_at", "closed_at", "final_state"}
    cleanup_keys = {"job_termination_requested", "evidence_scope", "job_empty", "job_active_processes", "job_observed_at", "pid_absent", "pid_snapshot", "pid_observed_at", "declared_ports_absent", "declared_ports_snapshot", "ports_observed_at"}
    integrity_keys = {"registry_audit_verified", "audit_events_digest", "observations_digest"}
    if type(body) is not dict or set(body) != top_keys or body["format_version"] != 1 or body["kind"] != "obveri.closeout.v1":
        raise ValueError("receipt schema is invalid")
    if body["lease_id"] != lease_id or body["candidate_digest"] != candidate:
        raise ValueError("receipt lease or candidate is invalid")
    if not isinstance(body["command_digest"], str) or not _SHA256.fullmatch(body["command_digest"]) or type(body["fence_generation"]) is not int or body["fence_generation"] < 1:
        raise ValueError("receipt authority evidence is invalid")
    receipt_identity = body["resource_identity"]
    if type(receipt_identity) is not dict or set(receipt_identity) != identity_keys or any(receipt_identity[key] != identity[key] for key in identity_keys):
        raise ValueError("receipt identity is invalid")
    lifecycle, cleanup, integrity = body["lifecycle"], body["cleanup"], body["integrity"]
    if type(lifecycle) is not dict or set(lifecycle) != lifecycle_keys or lifecycle["final_state"] != "CLOSED":
        raise ValueError("receipt lifecycle is invalid")
    if type(cleanup) is not dict or set(cleanup) != cleanup_keys:
        raise ValueError("receipt cleanup schema is invalid")
    fixed_cleanup = {"job_termination_requested": True, "evidence_scope": "point_in_time", "job_empty": True, "job_active_processes": 0, "pid_absent": True, "pid_snapshot": None, "declared_ports_absent": True}
    if any(cleanup[key] != expected for key, expected in fixed_cleanup.items()) or type(cleanup["declared_ports_snapshot"]) is not dict or any(type(value) is not list or value for value in cleanup["declared_ports_snapshot"].values()):
        raise ValueError("receipt cleanup proof is invalid")
    timestamps = [lifecycle["created_at"], lifecycle["closed_at"], cleanup["job_observed_at"], cleanup["pid_observed_at"], cleanup["ports_observed_at"]]
    if any(not _valid_rfc3339(value) for value in timestamps):
        raise ValueError("receipt timestamp is invalid")
    parsed = [datetime.fromisoformat(value[:-1] + "+00:00") for value in timestamps]
    if parsed != sorted(parsed):
        raise ValueError("receipt timestamps are out of order")
    if type(integrity) is not dict or set(integrity) != integrity_keys or integrity["registry_audit_verified"] is not True or any(not isinstance(integrity[key], str) or not _SHA256.fullmatch(integrity[key]) for key in ("audit_events_digest", "observations_digest")):
        raise ValueError("receipt commitment integrity is invalid")
    if not isinstance(body["preparation_proof"], str) or not _SHA256.fullmatch(body["preparation_proof"]):
        raise ValueError("receipt preparation proof is invalid")
    return body


def normalize_lifecycle_error(context: dict[str, Any], code: str, *, receipt: dict[str, Any] | None = None, observations: list[dict[str, Any]] | None = None) -> tuple[dict[str, Any], int]:
    """Construct, then independently validate, one exact v7 terminal row."""
    if code not in _APPROVED_LIFECYCLE_ROWS:
        raise ValueError("unknown lifecycle error")
    expected_event, stage, outcome, reason, started, cleanup, receipt_mode, final_state, remediation, action = _APPROVED_LIFECYCLE_ROWS[code]
    event = _event_base(context)
    event.update(
        event=expected_event, stage=stage, outcome=outcome,
        termination_reason=reason, cleanup_verified=cleanup,
        final_state=final_state,
        cleanup_observations=observations if cleanup is not None else None,
        error=_error(code, "run lifecycle failed; inspect authoritative evidence", remediation, action),
    )
    if not started:
        for key in ("active_at", "start_evidence_source", "start_latency_ms", "pid", "process_start_time", "containment_id", "candidate_digest", "resolved_executable"):
            event[key] = None
    if receipt_mode in {"required", "path_allowed"} and receipt is not None:
        event["receipt_path"] = receipt.get("receipt_path")
        event["receipt_digest"] = receipt.get("receipt_digest") if receipt_mode == "required" else None
    validate_run_document("event", event)
    return event, 1 if outcome == "runtime_failed" else 2


def _owner(
    registry: Path,
    run_dir: Path,
    ready: Queue,
    stop: threading.Event,
    _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> None:
    service = None
    close_error = None
    try:
        service = BrokerService.open(
            registry_path=registry, state_directory=run_dir, attached_stdio=True,
            _fault_hook=_fault_hook,
        )
        ready.put((True, None))
        service.serve(stop_event=stop)
    except BaseException as exc:  # owner reports; caller normalizes
        if isinstance(exc, (SystemExit, GeneratorExit)):
            raise
        if service is None:
            ready.put((False, exc))
        else:
            close_error = exc
    finally:
        if service is not None:
            try:
                service.close()
            except BaseException as exc:
                if isinstance(exc, (SystemExit, GeneratorExit)):
                    raise
                close_error = close_error or exc
        if service is not None:
            ready.put(("closed", close_error))


class BrokerResponseError(RuntimeError):
    def __init__(self, code: str, message: str | None = None):
        super().__init__(code)
        self.code = code
        self.message = message if isinstance(message, str) else ""


def _start_rejection_code(error: BrokerResponseError) -> str:
    """Distinguish an unknown listener from broker-owned policy conflicts.

    The broker's stable PREFLIGHT_BLOCKED message carries the sorted blocker
    codes.  Only UNKNOWN_PORT_LISTENER means the wrapper encountered an
    occupied port with no lifecycle authority.  LEASE_PORT_CONFLICT and every
    candidate/worktree/readiness/payload rejection are owned-known policy
    denials and must never be mislabeled merely because --port was present.
    """
    blockers = set(error.message.removeprefix("preflight blocked: ").split(","))
    if error.code == "PREFLIGHT_BLOCKED" and "UNKNOWN_PORT_LISTENER" in blockers:
        return "PORT_OWNED_UNKNOWN"
    return "START_POLICY_DENIED"


def _call_exact(client: BrokerClient, request_id: str, action: str, payload: dict[str, Any], *, transport_attempts: int = 2) -> dict[str, Any]:
    """Retry only a lost transport with the exact request id.

    A caller starting another logical operation must mint another id.  Broker
    errors are responses, not transport loss, and are never replayed here.
    """
    last: BaseException | None = None
    for attempt in range(transport_attempts):
        try:
            response = client.call(request_id=request_id, action=action, payload=payload)
            break
        except IpcUnavailable as exc:
            last = exc
            if attempt + 1 < transport_attempts:
                time.sleep(0.05 * (attempt + 1))
    else:
        assert last is not None
        raise last
    if not isinstance(response, dict) or response.get("ok") is not True or not isinstance(response.get("result"), dict):
        error = response.get("error") if isinstance(response, dict) else None
        code = error.get("code") if isinstance(error, dict) else "MALFORMED_RESPONSE"
        message = error.get("message") if isinstance(error, dict) else None
        raise BrokerResponseError(code, message)
    return response["result"]


def _call(client: BrokerClient, action: str, payload: dict[str, Any]) -> dict[str, Any]:
    return _call_exact(client, f"run-{action}-{secrets.token_hex(12)}", action, payload)


_STARTED_STATES = frozenset({"ACTIVE", "DRAINING", "CLEANING", "CLEANUP_BLOCKED", "EXITED", "CLOSED"})


def _exact_start_identity(status: dict[str, Any], candidate: str, lease_id: str, expected: dict[str, Any] | None = None) -> bool:
    valid = (
        status.get("lease_id") == lease_id
        and status.get("state") in _STARTED_STATES
        and status.get("candidate_digest") == candidate
        and type(status.get("pid")) is int
        and 1 <= status["pid"] <= 0xFFFFFFFF
        and (
            (type(status.get("process_start_time")) is int and status["process_start_time"] >= 0)
            or (isinstance(status.get("process_start_time"), str) and bool(status["process_start_time"]))
        )
        and isinstance(status.get("containment_id"), str)
        and bool(status["containment_id"])
    )
    if not valid or expected is None:
        return valid
    return all(status.get(key) == expected.get(key) for key in ("pid", "process_start_time", "containment_id"))


def _poll_classification(status: dict[str, Any], candidate: str, lease_id: str, identity: dict[str, Any]) -> str | None:
    """Classify negative poll evidence before the started-state gate.

    Status always legally carries the original identity tuple, even for a
    MISSING/QUARANTINED classification.  Never route a forged classification.
    """
    if status.get("lease_id") != lease_id or status.get("candidate_digest") != candidate:
        return "POLL_IDENTITY_MISMATCH"
    if any(status.get(key) != identity.get(key) for key in ("pid", "process_start_time", "containment_id")):
        return "POLL_IDENTITY_MISMATCH"
    classification = status.get("classification")
    if classification == "MISSING" or status.get("state") == "MISSING":
        return "POLL_MISSING"
    if classification == "MISMATCH" or status.get("state") == "QUARANTINED":
        return "POLL_QUARANTINED"
    return None


def _next_poll_delay(current: float) -> float:
    """Back off unchanged liveness probes without exceeding exit latency policy."""
    return min(current * 2, 1.0)


def _reconcile(
    client: BrokerClient,
    lease_id: str,
    candidate: str,
    *,
    attempts: int = 3,
    interrupt_seen: list[bool] | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Perform bounded logical polls; each logical poll has a fresh id."""
    absent = 0
    for logical in range(attempts):
        request_id = f"run-reconcile-{secrets.token_hex(12)}"
        try:
            status = _call_exact(client, request_id, "status", {"lease_id": lease_id})
        except BrokerResponseError as exc:
            if exc.code == "AUTHORITY_UNAVAILABLE":
                absent += 1
            else:
                return exc.code, None
        except BaseException as exc:
            if isinstance(exc, (SystemExit, GeneratorExit)):
                raise
            if isinstance(exc, KeyboardInterrupt) and interrupt_seen is not None:
                interrupt_seen[:] = [True]
        else:
            if _exact_start_identity(status, candidate, lease_id):
                return "FOUND", status
            if status.get("lease_id") != lease_id or status.get("candidate_digest") != candidate:
                return "UNRESOLVED", status
            classification = status.get("classification")
            if classification in {"MISSING", "MISMATCH"} or status.get("state") in {"MISSING", "QUARANTINED"}:
                return str(classification or status.get("state")), status
            return "UNRESOLVED", status
        if logical + 1 < attempts:
            time.sleep(0.05 * (logical + 1))
    return ("ABSENT", None) if absent == attempts else ("UNRESOLVED", None)


@dataclass(frozen=True)
class ShutdownResult:
    joined: bool
    closed: bool
    wakeup_joined: bool

    @property
    def verified(self) -> bool:
        return self.joined and self.closed and self.wakeup_joined


def force_process_exit(code: int = 2, *, exit_function=os._exit) -> None:
    """Isolated, injectable final escape when the daemon owner cannot join."""
    exit_function(code)


def _closeout_reconciled(
    client: BrokerClient, lease_id: str, candidate: str, identity: dict[str, Any], *,
    attempts: int = 3, interrupt_seen: list[bool] | None = None,
) -> dict[str, Any]:
    """Bound closeout ambiguity; every logical closeout/reconciliation gets a fresh id."""
    interrupted = False
    for logical in range(attempts):
        try:
            result = _call_exact(client, f"run-closeout-{secrets.token_hex(12)}", "closeout", {"lease_id": lease_id, "candidate_digest": candidate})
            if interrupted and interrupt_seen is not None:
                interrupt_seen[:] = [True]
            return result
        except BaseException as exc:
            if isinstance(exc, (SystemExit, GeneratorExit)):
                raise
            if isinstance(exc, KeyboardInterrupt):
                interrupted = True
                if interrupt_seen is not None:
                    interrupt_seen[:] = [True]
            reconciliation_interrupt = [False]
            outcome, status = _reconcile(
                client, lease_id, candidate, interrupt_seen=reconciliation_interrupt
            )
            if reconciliation_interrupt[0]:
                interrupted = True
                if interrupt_seen is not None:
                    interrupt_seen[:] = [True]
            if outcome in {"MISSING", "MISMATCH", "QUARANTINED"}:
                raise LifecycleFault("INTERRUPT_CLEANUP_UNVERIFIED" if interrupted else "CLOSEOUT_AUTHORITY_UNAVAILABLE")
            if outcome == "FOUND" and status is not None and not _exact_start_identity(status, candidate, lease_id, identity):
                raise LifecycleFault("INTERRUPT_CLEANUP_UNVERIFIED" if interrupted else "CLOSEOUT_AUTHORITY_UNAVAILABLE")
        if logical + 1 < attempts:
            time.sleep(0.05 * (logical + 1))
    raise LifecycleFault("INTERRUPT_CLEANUP_UNVERIFIED" if interrupted else "CLOSEOUT_AUTHORITY_UNAVAILABLE")


def _wait_named_pipe(client: BrokerClient, timeout: float) -> bool:
    if os.name != "nt":
        return True
    address = getattr(getattr(client, "_transport", None), "address", None)
    if not isinstance(address, str):
        return False
    milliseconds = max(1, min(int(timeout * 1000), 0xFFFFFFFF))
    return bool(ctypes.windll.kernel32.WaitNamedPipeW(address, milliseconds))


def _bounded_join(thread: threading.Thread, timeout: float, interrupt_seen: list[bool] | None) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            try:
                return not thread.is_alive()
            except Exception:
                return False
        try:
            thread.join(remaining)
            return not thread.is_alive()
        except KeyboardInterrupt:
            if interrupt_seen is not None:
                interrupt_seen[:] = [True]
        except (SystemExit, GeneratorExit):
            raise
        except Exception:
            return False


def _shutdown(
    client: BrokerClient | None,
    stop: threading.Event,
    thread: threading.Thread,
    ready: Queue,
    *,
    wakeup_timeout: float = 3.0,
    join_timeout: float = 8.0,
    interrupt_seen: list[bool] | None = None,
    _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> ShutdownResult:
    try:
        stop.set()
    except (SystemExit, GeneratorExit):
        raise
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt) and interrupt_seen is not None:
            interrupt_seen[:] = [True]
        return ShutdownResult(False, False, False)
    wakeup_joined = True
    if client is not None:
        def wake() -> None:
            try:
                if _wait_named_pipe(client, wakeup_timeout):
                    client.call(request_id=f"run-wakeup-{secrets.token_hex(12)}", action="status", payload={"lease_id": "wakeup-only"})
            except BaseException as exc:
                if isinstance(exc, (SystemExit, GeneratorExit)):
                    raise
        helper = threading.Thread(target=wake, daemon=True, name="obveri-run-wakeup")
        helper.start()
        wakeup_joined = _bounded_join(helper, wakeup_timeout, interrupt_seen)
    joined = _bounded_join(thread, join_timeout, interrupt_seen)
    if not joined:
        return ShutdownResult(False, False, wakeup_joined)
    try:
        if _fault_hook is not None:
            _fault_hook("shutdown", {"owner_joined": True})
    except (SystemExit, GeneratorExit):
        raise
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt) and interrupt_seen is not None:
            interrupt_seen[:] = [True]
        return ShutdownResult(True, False, wakeup_joined)
    close_result = None
    close_seen = False
    try:
        while not ready.empty():
            item = ready.get_nowait()
            if item[0] == "closed":
                close_seen = True
                close_result = item[1]
    except (SystemExit, GeneratorExit):
        raise
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt) and interrupt_seen is not None:
            interrupt_seen[:] = [True]
        return ShutdownResult(True, False, wakeup_joined)
    # If no client was established and the owner joined without publishing a
    # close record, startup failed before there was broker authority to close.
    # An explicit close record, when present, always wins (including failure).
    if client is None and not close_seen:
        return ShutdownResult(True, True, wakeup_joined)
    return ShutdownResult(True, close_seen and close_result is None, wakeup_joined)


def run_command(
    arguments: Any,
    *,
    stderr: TextIO | None = None,
    _fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> int:
    """Run the wrapper; ``_fault_hook`` is private, test-only, and inert by default."""
    stream = sys.stderr if stderr is None else stderr
    invoked_at = _now()
    invocation_monotonic = time.monotonic()
    locator_created = False
    result: Path | None = None
    locator: Path | None = None
    context: dict[str, Any] | None = None
    client: BrokerClient | None = None
    broker_thread: threading.Thread | None = None
    broker_stop: threading.Event | None = None
    broker_ready: Queue | None = None
    broker_shutdown = False
    interrupt_intent = [False]
    last_closeout: dict[str, Any] | None = None
    initialized_durable = False
    terminal_poll_evidence = False
    created_artifacts: list[Path] = []
    owned_artifacts: dict[Path, tuple[int, int, int, int]] = {}
    path_bindings: _PathBindings | None = None
    try:
        raw_argv = list(getattr(arguments, "child_argv", []))
        if sys.platform != "win32":
            raise RunBlocked("PLATFORM_UNSUPPORTED", "context", "platform_unsupported", "obveri run requires Windows")
        try:
            raw_argv = resolve_dev_command(raw_argv)
        except DevToolResolutionError as exc:
            raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", str(exc)) from exc
        if not raw_argv or Path(raw_argv[0]).suffix.casefold() != ".exe":
            raise RunBlocked("EXECUTABLE_UNSUPPORTED", "context", "unsupported_executable", "COMMAND must begin with a direct Windows .exe executable")
        _enable_wrapper_ctrl_c()
        actor = _validate_label(arguments.actor, "actor", required=True)
        session = _validate_label(arguments.session or f"session:{os.getpid()}:{secrets.token_hex(4)}", "session", required=True)
        client_id = _validate_label(arguments.client_id, "client-id")
        template_id = _validate_label(arguments.template_id, "template-id")
        concurrency = _validate_label(arguments.concurrency_scenario, "concurrency-scenario")
        if (arguments.workload_category == "concurrent") != (concurrency is not None):
            raise RunBlocked("CONTEXT_INVALID", "context", "invalid_context", "concurrency scenario is required only for concurrent workloads")
        ports = list(arguments.port)
        if len(ports) != len(set(ports)) or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise RunBlocked("PORT_INVALID", "context", "invalid_port", "ports must be unique integers in 1..65535")
        schedule = _schedule(arguments.cleanup_observe_seconds)
        caller_cwd = Path.cwd().resolve(strict=True)
        try:
            worktree = git_worktree_root(caller_cwd)
            digest_a = candidate_digest(worktree)
            repo_id = repository_id(worktree)
        except CandidateChangedError as exc:
            code = "GIT_REQUIRED" if "Git worktree" in str(exc) else "CANDIDATE_HASH_FAILED"
            raise RunBlocked(code, "context" if code == "GIT_REQUIRED" else "candidate", "git_required" if code == "GIT_REQUIRED" else "candidate_hash_failed", "candidate identity is unavailable", policy=code == "GIT_REQUIRED") from exc
        executable = _resolve_executable(raw_argv)
        argv = [str(executable), *raw_argv[1:]]
        local_text = os.environ.get("LOCALAPPDATA")
        if not local_text:
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "LOCALAPPDATA is unavailable")
        local = Path(local_text)
        if not local.is_absolute() or not local.exists() or not local.is_dir():
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "LOCALAPPDATA must be an existing absolute directory")
        local = local.resolve(strict=True)
        _direct(local, kind="LOCALAPPDATA")
        locator = local / f"obveri-run-{os.getpid()}.v1.json"
        if locator.exists():
            raise RunBlocked("LOCATOR_COLLISION", "path", "locator_collision", "authoritative PID locator already exists")
        registry_default = local / "Obveri" / "resources.db"
        runtime_default = local / "Obveri" / "runs"
        registry = _absolute(getattr(arguments, "registry", None), registry_default, "registry", parent_required=getattr(arguments, "registry", None) is not None)
        runtime_root = _absolute(arguments.runtime_root, runtime_default, "runtime root", parent_required=arguments.runtime_root is not None)
        explicit_result = _absolute(arguments.result_jsonl, local / "unused", "result JSONL", parent_required=True) if arguments.result_jsonl else None
        registry_paths = (registry, Path(str(registry) + "-journal"), Path(str(registry) + "-wal"), Path(str(registry) + "-shm"))
        for candidate_path in (*registry_paths, runtime_root, locator):
            _separate(candidate_path, worktree, "durable storage must be outside the worktree")
        for candidate_path in registry_paths:
            _separate(candidate_path, runtime_root, "registry storage and runtime root must be separate")
            _separate(candidate_path, locator, "registry storage and locator must be separate")
        _separate(locator, runtime_root, "locator and runtime root must be separate")
        if explicit_result:
            _separate(explicit_result, runtime_root, "explicit result must be outside runtime root")
            _separate(explicit_result, worktree, "explicit result must be outside worktree")
            for sidecar in (registry, Path(str(registry) + "-journal"), Path(str(registry) + "-wal"), Path(str(registry) + "-shm"), locator):
                _separate(explicit_result, sidecar, "result conflicts with authoritative storage")
            if explicit_result.exists():
                raise RunBlocked("RESULT_COLLISION", "path", "result_collision", "result path already exists")
        path_bindings = _PathBindings.capture([
            worktree, *registry_paths, runtime_root, locator,
            *([explicit_result] if explicit_result is not None else []),
        ])
        parent_tokens = {local: _ownership_token(local)}
        for parent in {registry.parent, runtime_root.parent, explicit_result.parent if explicit_result else local}:
            if parent.exists():
                parent_tokens[parent] = _ownership_token(parent)

        run_id = "run-" + secrets.token_hex(16)
        lease_id = "lease-" + secrets.token_hex(16)
        run_dir = runtime_root / lease_id
        result = explicit_result or run_dir / "events.v1.jsonl"
        timezone_offset = int((datetime.now().astimezone().utcoffset() or datetime.now(UTC).utcoffset()).total_seconds() // 60)
        context = {
            "run_id": run_id, "lease_id": lease_id, "locator": locator, "result": result,
            "run_dir": run_dir,
            "invoked_at": invoked_at, "timezone_offset": timezone_offset, "repository_id": repo_id,
            "client_id": client_id, "template_id": template_id, "workload_category": arguments.workload_category,
            "concurrency_scenario": concurrency, "schedule": schedule,
        }
        locator_body = {
            "schema_version": 1, "record_type": "obveri_run_locator", "wrapper_pid": os.getpid(),
            "run_id": run_id, "lease_id": lease_id, "phase": "initializing", "invoked_at": invoked_at,
            "updated_at": _now(), "locator_path": str(locator), "intended_run_directory": str(run_dir),
            "intended_result_jsonl": str(result), "result_jsonl": None, "evidence_path": str(locator),
            "receipt_path": None, "terminal_event": None, "error": None,
        }
        validate_run_document("locator", locator_body)
        path_bindings.require("before-locator-create", locator, runtime_root, registry, *registry_paths, worktree)
        _require_owned(local, parent_tokens[local])
        try:
            locator_token = _exclusive_json(locator, locator_body, parent_token=parent_tokens[local])
        except FileExistsError as exc:
            raise RunBlocked("LOCATOR_COLLISION", "path", "locator_collision", "authoritative PID locator was concurrently created") from exc
        locator_created = True
        path_bindings.bind(locator)
        created_artifacts.append(locator)
        owned_artifacts[locator] = locator_token
        # Only these default directories may be bootstrapped after locator durability.
        if arguments.runtime_root is None or getattr(arguments, "registry", None) is None:
            parent = local / "Obveri"
            if not parent.exists():
                _require_owned(local, parent_tokens[local])
                parent.mkdir(exist_ok=False)
                _require_owned(local, parent_tokens[local])
                created_artifacts.append(parent)
                owned_artifacts[parent] = _ownership_token(parent)
                path_bindings.bind(parent)
                parent_tokens[parent] = owned_artifacts[parent]
            elif parent not in parent_tokens:
                parent_tokens[parent] = _ownership_token(parent)
            _require_owned(parent, parent_tokens[parent])
            _direct(parent, kind="default storage")
        # Explicit and default runtime roots both permit one absent final leaf.
        # Creation is exclusive and bound to the parent token captured before
        # the locator became durable.
        if not runtime_root.exists():
            path_bindings.require("before-runtime-root-create", runtime_root)
            runtime_parent_token = parent_tokens.get(runtime_root.parent)
            if runtime_parent_token is None:
                runtime_parent_token = _ownership_token(runtime_root.parent)
            _require_owned(runtime_root.parent, runtime_parent_token)
            runtime_root.mkdir(exist_ok=False)
            path_bindings.require("after-runtime-root-create", runtime_root.parent)
            _require_owned(runtime_root.parent, runtime_parent_token)
            created_artifacts.append(runtime_root)
            owned_artifacts[runtime_root] = _ownership_token(runtime_root)
            path_bindings.bind(runtime_root)
        else:
            path_bindings.require("before-existing-runtime-root-use", runtime_root)
        _direct(runtime_root, kind="runtime root")
        parent_tokens[runtime_root] = owned_artifacts.get(runtime_root, _ownership_token(runtime_root))
        _require_owned(runtime_root, parent_tokens[runtime_root])
        path_bindings.require("before-run-directory-create", runtime_root)
        run_dir.mkdir(parents=False, exist_ok=False)
        path_bindings.require("after-run-directory-create", runtime_root)
        _require_owned(runtime_root, parent_tokens[runtime_root])
        created_artifacts.append(run_dir)
        owned_artifacts[run_dir] = _ownership_token(run_dir)
        path_bindings.bind(run_dir)
        run_token = owned_artifacts[run_dir]
        result_parent = result.parent
        if result_parent == run_dir:
            _require_owned(run_dir, run_token)
        else:
            path_bindings.require("before-explicit-result-create", result_parent, result)
            _require_owned(result_parent, parent_tokens[result_parent])
        result_parent_token = run_token if result_parent == run_dir else parent_tokens[result_parent]
        descriptor = os.open(result, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        path_bindings.require("after-result-create", result_parent)
        _require_owned(result_parent, result_parent_token)
        created_artifacts.append(result)
        owned_artifacts[result] = _ownership_token(result)
        path_bindings.bind(result)
        _direct(result, kind="result stream")
        initialized = _event_base(context)
        initialized.update(event="initialized", stage="initialization", outcome="initializing")
        _append_event(result, initialized, expected_token=owned_artifacts[result])
        initialized_durable = True
        locator_body.update(phase="initialized", updated_at=_now(), result_jsonl=str(result), evidence_path=str(result))
        owned_artifacts[locator] = _replace_json(locator, locator_body, expected_token=owned_artifacts[locator], parent_token=parent_tokens[local])
        path_bindings.bind(locator)
        _emit("OBVERI_EVENT_V1", initialized, stream)

        path_bindings.require("before-registry-open", registry, *registry_paths)
        _require_owned(registry.parent, parent_tokens[registry.parent])
        registry_token_before = _ownership_token(registry) if registry.exists() else None
        ready: Queue = Queue()
        stop = threading.Event()
        owner_args = (registry, run_dir, ready, stop)
        if _fault_hook is not None:
            owner_args += (_fault_hook,)
        thread = threading.Thread(
            target=_owner, args=owner_args,
            daemon=True, name="obveri-run-broker",
        )
        broker_ready, broker_stop, broker_thread = ready, stop, thread
        thread.start()
        try:
            opened, failure = ready.get(timeout=10)
        except Exception as exc:
            raise LifecycleFault("BROKER_STARTUP_FAILED") from exc
        if opened is not True:
            raise LifecycleFault("BROKER_STARTUP_FAILED")
        path_bindings.require("after-registry-open", registry)
        # SQLite owns the lifecycle of -journal/-wal/-shm once the registry is
        # open.  Their inode may legitimately change when another broker using
        # the same registry checkpoints or closes.  Pre-open bindings above
        # still catch foreign substitution before use; post-open we require
        # every sidecar that exists to remain a direct non-reparse path.
        for sidecar in registry_paths[1:]:
            if sidecar.exists():
                _direct(sidecar, kind="registry sidecar")
        _require_owned(registry.parent, parent_tokens[registry.parent])
        if not registry.is_file():
            raise LifecycleFault("BROKER_STARTUP_FAILED")
        registry_token_after = _ownership_token(registry)
        if registry_token_before is not None and registry_token_after != registry_token_before:
            raise RunBlocked("PATH_INVALID", "path", "invalid_path", "registry file was replaced during broker open")
        _direct(registry, kind="registry")
        owned_artifacts[registry] = registry_token_after
        path_bindings.bind(registry)
        try:
            client = BrokerClient.open(run_dir)
            receipts_directory = run_dir / "receipts"
            _require_owned(run_dir, run_token)
            _direct(receipts_directory, kind="broker receipts")
            if not receipts_directory.is_dir():
                raise OSError("receipt directory unavailable")
        except (OSError, IpcUnavailable) as exc:
            raise LifecycleFault("BROKER_STARTUP_FAILED") from exc
        context["receipts_directory"] = receipts_directory
        context["receipts_token"] = _ownership_token(receipts_directory)
        context["broker_ready"] = True
        path_bindings.require("before-candidate-rehash", worktree, registry, runtime_root, locator, result)
        for sidecar in registry_paths[1:]:
            if sidecar.exists():
                _direct(sidecar, kind="registry sidecar")
        try:
            digest_b = candidate_digest(worktree)
        except BaseException as exc:
            if isinstance(exc, (SystemExit, GeneratorExit)):
                raise
            if isinstance(exc, KeyboardInterrupt):
                interrupt_intent[:] = [True]
            broker_shutdown = _shutdown(client, stop, thread, ready, interrupt_seen=interrupt_intent, _fault_hook=_fault_hook).verified
            raise LifecycleFault("INTERNAL_ERROR_CANDIDATE") from exc
        if digest_a != digest_b:
            broker_shutdown = _shutdown(client, stop, thread, ready, interrupt_seen=interrupt_intent, _fault_hook=_fault_hook).verified
            code = "CANDIDATE_DRIFT" if broker_shutdown else "SHUTDOWN_UNVERIFIED_BEFORE_CHILD"
            terminal, exit_code = normalize_lifecycle_error(context, code)
            _append_event(result, terminal, expected_token=owned_artifacts[result])
            _emit("OBVERI_EVENT_V1", terminal, stream)
            locator_body.update(phase="terminal", updated_at=_now(), terminal_event=terminal["event"], error=terminal["error"])
            owned_artifacts[locator] = _replace_json(locator, locator_body, expected_token=owned_artifacts[locator], parent_token=parent_tokens[local])
            if not broker_shutdown and thread.is_alive():
                force_process_exit(2)
            return 2 if not broker_shutdown else exit_code
        context["candidate"] = digest_b
        context["executable"] = str(executable)
        start_payload = {
            "lease_id": lease_id, "project_path": str(worktree), "worktree_path": str(worktree),
            "owner_actor_id": actor, "owner_session_id": session, "candidate_digest": digest_b,
            "argv": argv, "cwd": str(caller_cwd), "declared_ports": sorted(ports), "risk_class": "low",
        }
        start_source = "direct"
        start_interrupted = False
        try:
            if _fault_hook is not None:
                _fault_hook("before_dispatch", {"action": "start"})
            start = _call_exact(client, f"run-start-{secrets.token_hex(12)}", "start", start_payload)
        except BrokerResponseError as exc:
            # Only explicit, compensated/rejected responses prove no child.  Every
            # malformed or unexpected response is ambiguous and reconciled.
            if exc.code in {"PREFLIGHT_BLOCKED", "READINESS_BLOCKED", "INVALID_PAYLOAD", "START_FAILED"}:
                raise LifecycleFault(_start_rejection_code(exc)) from exc
            reconciliation, recovered = _reconcile(
                client, lease_id, digest_b, interrupt_seen=interrupt_intent
            )
            if reconciliation == "ABSENT":
                raise LifecycleFault("START_RECONCILED_ABSENT")
            if reconciliation != "FOUND" or recovered is None:
                raise LifecycleFault("START_RECONCILIATION_UNRESOLVED")
            start = recovered
            start_source = "reconciled"
        except BaseException as exc:
            if isinstance(exc, (SystemExit, GeneratorExit)):
                raise
            if isinstance(exc, KeyboardInterrupt):
                interrupt_intent[:] = [True]
                start_interrupted = True
            reconciliation, recovered = _reconcile(
                client, lease_id, digest_b, interrupt_seen=interrupt_intent
            )
            if reconciliation == "ABSENT" and not interrupt_intent[0]:
                raise LifecycleFault("START_RECONCILED_ABSENT")
            if reconciliation != "FOUND" or recovered is None:
                raise LifecycleFault(
                    "INTERRUPT_BEFORE_START_UNRESOLVED"
                    if interrupt_intent[0]
                    else "START_RECONCILIATION_UNRESOLVED"
                )
            start = recovered
            start_source = "reconciled"
        if not _exact_start_identity(start, digest_b, lease_id) or (start_source == "direct" and start.get("state") != "ACTIVE"):
            raise LifecycleFault("INTERNAL_ERROR_START")
        identity = {key: start[key] for key in ("pid", "process_start_time", "containment_id")}
        context.update(identity=identity, pid=identity["pid"])
        context["active_at"] = _now()
        context["start_source"] = start_source
        context["start_latency_ms"] = round((time.monotonic() - invocation_monotonic) * 1000, 3)
        started = _event_base(context)
        started.update(event="started", stage="start", outcome="running")
        _append_event(result, started, expected_token=owned_artifacts[result])  # JSONL-only while child may be alive.

        interrupted = start_interrupted
        child_exit: int | None = None
        recovered_state = start.get("state")
        if recovered_state in {"EXITED", "CLOSED"}:
            candidate_exit = start.get("exit_code")
            if type(candidate_exit) is int and 0 <= candidate_exit <= 0xFFFFFFFF:
                child_exit = candidate_exit
        poll_delay = 0.05
        try:
            while not interrupted and recovered_state == "ACTIVE":
                try:
                    status = _call_exact(
                        client,
                        f"run-probe-{secrets.token_hex(12)}",
                        "probe",
                        {"lease_id": lease_id},
                    )
                    probe_negative = _poll_classification(
                        status, digest_b, lease_id, identity
                    )
                    if probe_negative == "POLL_IDENTITY_MISMATCH" or not _exact_start_identity(
                        status, digest_b, lease_id, identity
                    ):
                        raise LifecycleFault("POLL_IDENTITY_MISMATCH")
                    if status.get("classification") != "MATCH":
                        status = _call_exact(
                            client,
                            f"run-poll-{secrets.token_hex(12)}",
                            "status",
                            {"lease_id": lease_id},
                        )
                except BaseException as exc:
                    if isinstance(exc, (SystemExit, GeneratorExit)):
                        raise
                    if isinstance(exc, KeyboardInterrupt):
                        interrupt_intent[:] = [True]
                        interrupted = True
                    reconciliation, recovered = _reconcile(
                        client, lease_id, digest_b, interrupt_seen=interrupt_intent
                    )
                    if reconciliation == "MISSING":
                        terminal_poll_evidence = True
                        raise LifecycleFault("POLL_MISSING")
                    if reconciliation in {"MISMATCH", "QUARANTINED"}:
                        terminal_poll_evidence = True
                        raise LifecycleFault("POLL_QUARANTINED")
                    if reconciliation != "FOUND" or recovered is None:
                        raise LifecycleFault("POLL_AUTHORITY_UNAVAILABLE")
                    status = recovered
                negative = _poll_classification(status, digest_b, lease_id, identity)
                if negative is not None:
                    terminal_poll_evidence = negative in {"POLL_MISSING", "POLL_QUARANTINED"}
                    raise LifecycleFault(negative)
                if not _exact_start_identity(status, digest_b, lease_id, identity):
                    raise LifecycleFault("POLL_IDENTITY_MISMATCH")
                classification = status.get("classification")
                if classification == "MATCH":
                    time.sleep(poll_delay)
                    poll_delay = _next_poll_delay(poll_delay)
                    continue
                if status.get("classification") == "EXITED":
                    child_exit = status.get("exit_code")
                    if type(child_exit) is not int or not 0 <= child_exit <= 0xFFFFFFFF:
                        raise RuntimeError("invalid exit evidence")
                    break
                raise RuntimeError("poll evidence unavailable")
        except KeyboardInterrupt:
            interrupt_intent[:] = [True]
            interrupted = True
            reconciliation, recovered = _reconcile(
                client, lease_id, digest_b, interrupt_seen=interrupt_intent
            )
            if reconciliation != "FOUND" or recovered is None or not _exact_start_identity(recovered, digest_b, lease_id, identity):
                raise LifecycleFault("INTERRUPT_CLEANUP_UNVERIFIED")
        closeout_interrupt = interrupt_intent
        closeout = _closeout_reconciled(client, lease_id, digest_b, identity, interrupt_seen=closeout_interrupt)
        interrupted = interrupted or closeout_interrupt[0]
        last_closeout = closeout
        try:
            verify_committed_receipt(
                closeout, lease_id=lease_id, candidate=digest_b, identity=identity,
                receipts_directory=context["receipts_directory"], directory_token=context["receipts_token"],
            )
        except ValueError as exc:
            raise LifecycleFault("CLOSEOUT_RECEIPT_INVALID") from exc
        broker_shutdown = _shutdown(client, stop, thread, ready, interrupt_seen=interrupt_intent, _fault_hook=_fault_hook).verified
        if not broker_shutdown:
            raise LifecycleFault("SHUTDOWN_UNVERIFIED_AFTER_CHILD")
        interrupted = interrupted or interrupt_intent[0]
        context["anchor_at"], observations, cleanup_ok = _collect_cleanup_observations(
            context["pid"], ports, schedule, interrupt_seen=interrupt_intent
        )
        if _fault_hook is not None:
            _fault_hook("after_cleanup_observations", {"cleanup_verified": cleanup_ok})
        interrupted = interrupted or interrupt_intent[0]
        recovered_closed_without_exit = cleanup_ok and not interrupted and child_exit is None
        if recovered_closed_without_exit:
            terminal, terminal_exit = normalize_lifecycle_error(
                context, "INTERNAL_ERROR_AFTER_CLEAN_CLOSE", receipt=closeout, observations=observations
            )
        else:
            terminal_exit = None
            terminal = _event_base(context)
            terminal.update(
                event="completed" if cleanup_ok else "blocked", stage="shutdown",
                outcome=("interrupted" if interrupted else "child_exited") if cleanup_ok else "evidence_blocked",
                termination_reason=("user_interrupt" if interrupted else "natural_exit") if cleanup_ok else "post_cleanup_observation_failed",
                child_exit_code=None if interrupted or not cleanup_ok else child_exit,
                final_state="CLOSED", cleanup_verified=cleanup_ok,
                receipt_path=closeout["receipt_path"], receipt_digest=closeout["receipt_digest"],
                cleanup_observations=observations,
                error=None if cleanup_ok else _error("POST_CLEANUP_OBSERVATION_FAILED", "post-release cleanup observation failed", "preserve_and_escalate_evidence", "escalate_evidence"),
            )
        _append_event(result, terminal, expected_token=owned_artifacts[result])
        _emit("OBVERI_EVENT_V1", terminal, stream)
        locator_body.update(
            phase="terminal", updated_at=_now(), terminal_event=terminal["event"],
            receipt_path=closeout["receipt_path"], error=terminal["error"], evidence_path=str(result),
        )
        owned_artifacts[locator] = _replace_json(locator, locator_body, expected_token=owned_artifacts[locator], parent_token=parent_tokens[local])
        if recovered_closed_without_exit:
            assert terminal_exit is not None
            return terminal_exit
        if not cleanup_ok:
            return 2
        if interrupted:
            return 130
        assert child_exit is not None
        return child_exit if child_exit < 0x80000000 else child_exit - 0x100000000
    except LifecycleFault as fault:
        clean_physical = False
        if (not terminal_poll_evidence and client is not None and context is not None
                and context.get("candidate") and context.get("identity")):
            try:
                cleanup_receipt = _closeout_reconciled(
                    client, context["lease_id"], context["candidate"], context["identity"],
                    interrupt_seen=interrupt_intent,
                )
                verify_committed_receipt(
                    cleanup_receipt, lease_id=context["lease_id"], candidate=context["candidate"],
                    identity=context["identity"], receipts_directory=context["receipts_directory"],
                    directory_token=context["receipts_token"],
                )
                last_closeout = cleanup_receipt
                clean_physical = True
            except BaseException:
                clean_physical = False
        if not broker_shutdown and broker_thread is not None and broker_stop is not None and broker_ready is not None:
            broker_shutdown = _shutdown(client, broker_stop, broker_thread, broker_ready, interrupt_seen=interrupt_intent, _fault_hook=_fault_hook).verified
        code = fault.code
        child_started = bool(context and context.get("pid"))
        if not broker_shutdown:
            code = "SHUTDOWN_UNVERIFIED_AFTER_CHILD" if child_started else "SHUTDOWN_UNVERIFIED_BEFORE_CHILD"
        if result is not None and result.exists() and locator is not None and context is not None:
            terminal, exit_code = normalize_lifecycle_error(context, code, receipt=last_closeout, observations=[] if LIFECYCLE_ERRORS[code][4] is not None else None)
            persisted, owned_artifacts[locator] = _persist_terminal(
                result=result, terminal=terminal, result_token=owned_artifacts[result],
                locator=locator, locator_token=owned_artifacts[locator], locator_parent_token=parent_tokens[local],
            )
            # Never share stderr with a possibly live child or an unjoined
            # broker.  The JSONL remains authoritative on uncertainty.
            if persisted and broker_shutdown and (not child_started or clean_physical):
                _emit("OBVERI_EVENT_V1", terminal, stream)
            if not persisted or (broker_thread is not None and broker_thread.is_alive()):
                force_process_exit(2)
                return 2  # reachable only through an injected non-terminating force function
            return 2 if not broker_shutdown else exit_code
        if broker_thread is not None and broker_thread.is_alive():
            force_process_exit(2)
        return 2 if not broker_shutdown else (1 if LIFECYCLE_ERRORS[code][1] == "runtime_failed" else 2)
    except RunBlocked as block:
        if locator_created and locator is not None and context is not None:
            if not initialized_durable:
                try:
                    _record_initialization_blocked(locator=locator, context=context, created=created_artifacts, owned=owned_artifacts)
                except BaseException:
                    force_process_exit(2)
                return 2
            if not broker_shutdown and broker_thread is not None and broker_stop is not None and broker_ready is not None:
                broker_shutdown = _shutdown(client, broker_stop, broker_thread, broker_ready, interrupt_seen=interrupt_intent, _fault_hook=_fault_hook).verified
            child_started = context.get("pid") is not None
            if not broker_shutdown:
                code = "SHUTDOWN_UNVERIFIED_AFTER_CHILD" if child_started else "SHUTDOWN_UNVERIFIED_BEFORE_CHILD"
            elif child_started:
                code = "SHUTDOWN_UNVERIFIED_AFTER_CHILD"
            elif context.get("candidate") is not None:
                code = "INTERNAL_ERROR_START"
            else:
                code = "BROKER_STARTUP_FAILED"
            terminal, exit_code = normalize_lifecycle_error(context, code, observations=[] if _APPROVED_LIFECYCLE_ROWS[code][5] is not None else None)
            persisted, owned_artifacts[locator] = _persist_terminal(
                result=result, terminal=terminal, result_token=owned_artifacts[result],
                locator=locator, locator_token=owned_artifacts[locator], locator_parent_token=parent_tokens[local],
            )
            if persisted and broker_shutdown and not child_started:
                _emit("OBVERI_EVENT_V1", terminal, stream)
            if not persisted or (broker_thread is not None and broker_thread.is_alive()):
                force_process_exit(2)
                return 2
            return exit_code if broker_shutdown else 2
        _emit("OBVERI_PRECHECK_V1", _precheck(block, invoked_at), stream)
        return 2
    except BaseException as unexpected:
        if isinstance(unexpected, (SystemExit, GeneratorExit)):
            raise
        if isinstance(unexpected, KeyboardInterrupt):
            interrupt_intent[:] = [True]
        if locator_created and not initialized_durable and locator is not None and context is not None:
            try:
                _record_initialization_blocked(
                    locator=locator,
                    context=context,
                    created=created_artifacts,
                    owned=owned_artifacts,
                )
            except BaseException:
                # Locator remains the first durable, authoritative artifact even
                # when secondary evidence cannot be completed.
                force_process_exit(2)
            return 2
        # Once a start may have happened, preserve the original authority long
        # enough to attempt candidate-bound closeout.  Never return a child code
        # from this uncertainty path.
        late_interrupt = isinstance(unexpected, KeyboardInterrupt)
        cleanup_receipt = last_closeout
        clean_close = False
        if (
            client is not None and context is not None
            and context.get("candidate") is not None and context.get("identity") is not None
        ):
            try:
                if cleanup_receipt is None and not broker_shutdown:
                    cleanup_receipt = _closeout_reconciled(
                        client, context["lease_id"], context["candidate"], context["identity"],
                        interrupt_seen=interrupt_intent,
                    )
                if cleanup_receipt is None:
                    raise ValueError("closeout receipt unavailable")
                verify_committed_receipt(
                    cleanup_receipt, lease_id=context["lease_id"], candidate=context["candidate"],
                    identity=context["identity"], receipts_directory=context["receipts_directory"],
                    directory_token=context["receipts_token"],
                )
                clean_close = True
            except BaseException:
                cleanup_receipt = None
        if (
            not broker_shutdown
            and broker_thread is not None
            and broker_stop is not None
            and broker_ready is not None
        ):
            broker_shutdown = _shutdown(
                client, broker_stop, broker_thread, broker_ready,
                interrupt_seen=interrupt_intent, _fault_hook=_fault_hook,
            ).verified
        late_interrupt_completed = False
        if locator_created and locator is not None and context is not None:
            child_started = context.get("pid") is not None
            clean_close = bool(child_started and clean_close and broker_shutdown)
            observations: list[dict[str, Any]] | None = [] if child_started else None
            if clean_close:
                context["anchor_at"], observations, observation_ok = _collect_cleanup_observations(
                    context["pid"], ports, context["schedule"], interrupt_seen=interrupt_intent
                )
                if late_interrupt and observation_ok:
                    terminal = _event_base(context)
                    terminal.update(
                        event="completed", stage="shutdown", outcome="interrupted",
                        termination_reason="user_interrupt", child_exit_code=None,
                        final_state="CLOSED", cleanup_verified=True,
                        receipt_path=cleanup_receipt["receipt_path"],
                        receipt_digest=cleanup_receipt["receipt_digest"],
                        cleanup_observations=observations, error=None,
                    )
                    late_interrupt_completed = True
                else:
                    code = "INTERNAL_ERROR_AFTER_CLEAN_CLOSE" if observation_ok else "POST_CLEANUP_OBSERVATION_FAILED"
            else:
                if child_started:
                    code = "SHUTDOWN_UNVERIFIED_AFTER_CHILD"
                elif context.get("candidate") is not None:
                    code = "INTERNAL_ERROR_START"
                elif context.get("broker_ready"):
                    code = "INTERNAL_ERROR_CANDIDATE"
                else:
                    code = "BROKER_STARTUP_FAILED"
            if result is not None and result.exists():
                if not late_interrupt_completed:
                    terminal, _ = normalize_lifecycle_error(context, code, receipt=cleanup_receipt, observations=observations)
                persisted, owned_artifacts[locator] = _persist_terminal(
                    result=result, terminal=terminal, result_token=owned_artifacts[result],
                    locator=locator, locator_token=owned_artifacts[locator], locator_parent_token=parent_tokens[local],
                )
                if persisted and broker_shutdown and (not child_started or clean_close):
                    _emit("OBVERI_EVENT_V1", terminal, stream)
                if not persisted:
                    force_process_exit(2)
                    return 2
            elif late_interrupt_completed:
                force_process_exit(2)
                return 2
        else:
            block = RunBlocked("CONTEXT_INVALID", "context", "invalid_context", "run preflight failed", policy=False)
            _emit("OBVERI_PRECHECK_V1", _precheck(block, invoked_at), stream)
        if broker_thread is not None and broker_thread.is_alive():
            force_process_exit(2)
        if late_interrupt_completed:
            return 130
        if locator_created and context is not None:
            return 1 if LIFECYCLE_ERRORS[code][1] == "runtime_failed" and broker_shutdown else 2
        return 1
