from __future__ import annotations

import json
import hashlib
import ctypes
import io
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from queue import Queue
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.ipc import IpcUnavailable
from obveri.observer import LocalProcessObserver
from obveri.run_command import (
    EVENT_KEYS,
    LIFECYCLE_ERRORS,
    _call_exact,
    _bounded_join,
    _closeout_reconciled,
    _creation_identity,
    _append_event,
    _exclusive_json,
    _replace_json,
    _poll_classification,
    _persist_terminal,
    _precheck,
    BrokerResponseError,
    LifecycleFault,
    RunBlocked,
    ShutdownResult,
    _event_base,
    _direct,
    _ownership_token,
    _reconcile,
    _record_initialization_blocked,
    _shutdown,
    _start_rejection_code,
    force_process_exit,
    normalize_lifecycle_error,
    run_command,
    validate_run_document,
    verify_committed_receipt,
    _canonical,
    _PathBindings,
    _resolve_executable,
)


class ScriptedClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def call(self, **request):
        self.calls.append(request)
        value = next(self.responses)
        if isinstance(value, BaseException):
            raise value
        return value


class RunReconciliationTests(unittest.TestCase):
    def test_arbitrary_direct_poll_and_closeout_exceptions_enter_bounded_reconciliation(self):
        candidate = "9" * 64
        identity = {"pid": 42, "process_start_time": 99, "containment_id": "job:one"}
        active = {"ok": True, "result": {
            "lease_id": "lease-x", "state": "ACTIVE", "classification": "MATCH",
            **identity, "candidate_digest": candidate, "exit_code": None,
        }}
        closed = {"ok": True, "result": {
            "lease_id": "lease-x", "state": "CLOSED", **identity,
            "candidate_digest": candidate, "cleanup_verified": True,
            "receipt_digest": "a" * 64,
            "receipt_path": str(Path.cwd() / ("sha256-" + "a" * 64 + ".json")),
        }}

        poll_client = ScriptedClient([RuntimeError("arbitrary poll failure"), active])
        with self.assertRaises(RuntimeError):
            _call_exact(poll_client, "direct-poll", "status", {"lease_id": "lease-x"})
        with mock.patch("obveri.run_command.time.sleep"):
            outcome, recovered = _reconcile(poll_client, "lease-x", candidate, attempts=1)
        self.assertEqual((outcome, recovered), ("FOUND", active["result"]))
        self.assertEqual([call["action"] for call in poll_client.calls], ["status", "status"])

        close_client = ScriptedClient([RuntimeError("arbitrary close ambiguity"), active, closed])
        with mock.patch("obveri.run_command.time.sleep"):
            result = _closeout_reconciled(close_client, "lease-x", candidate, identity, attempts=2)
        self.assertEqual(result, closed["result"])
        self.assertEqual([call["action"] for call in close_client.calls], ["closeout", "status", "closeout"])

    def test_helper_control_flow_exceptions_are_never_reconciled_or_swallowed(self):
        for exceptional in (SystemExit(7), GeneratorExit()):
            with self.subTest(exception=type(exceptional).__name__):
                with self.assertRaises(type(exceptional)):
                    _reconcile(ScriptedClient([exceptional]), "lease-x", "a" * 64, attempts=1)
                with self.assertRaises(type(exceptional)):
                    _closeout_reconciled(
                        ScriptedClient([exceptional]), "lease-x", "a" * 64,
                        {"pid": 1, "process_start_time": 1, "containment_id": "job:x"}, attempts=1,
                    )

    def test_declared_port_rejection_distinguishes_unknown_from_broker_owned(self):
        self.assertEqual(
            _start_rejection_code(BrokerResponseError("PREFLIGHT_BLOCKED", "preflight blocked: UNKNOWN_PORT_LISTENER")),
            "PORT_OWNED_UNKNOWN",
        )
        for message in (
            "preflight blocked: LEASE_PORT_CONFLICT",
            "preflight blocked: LEASE_PORT_CONFLICT,WORKTREE_CONFLICT",
            "preflight blocked: WORKTREE_CONFLICT",
        ):
            with self.subTest(message=message):
                self.assertEqual(
                    _start_rejection_code(BrokerResponseError("PREFLIGHT_BLOCKED", message)),
                    "START_POLICY_DENIED",
                )

    def test_call_exact_retains_broker_message_for_stable_rejection_mapping(self):
        client = ScriptedClient([{"ok": False, "error": {
            "code": "PREFLIGHT_BLOCKED", "message": "preflight blocked: LEASE_PORT_CONFLICT"
        }}])
        with self.assertRaises(BrokerResponseError) as caught:
            _call_exact(client, "request", "start", {})
        self.assertEqual(caught.exception.message, "preflight blocked: LEASE_PORT_CONFLICT")

    def test_exact_transport_retry_reuses_id(self):
        client = ScriptedClient([
            IpcUnavailable("lost response"),
            {"ok": True, "result": {"state": "ACTIVE"}},
        ])
        result = _call_exact(client, "request-fixed", "status", {"lease_id": "lease-x"})
        self.assertEqual(result["state"], "ACTIVE")
        self.assertEqual([call["request_id"] for call in client.calls], ["request-fixed", "request-fixed"])

    def test_logical_reconciliation_mints_new_ids_but_exact_retry_reuses_one(self):
        candidate = "a" * 64
        client = ScriptedClient([
            IpcUnavailable("first transport"),
            IpcUnavailable("first retry"),
            IpcUnavailable("second transport"),
            {"ok": True, "result": {
                "lease_id": "lease-x", "state": "ACTIVE", "classification": "MATCH", "pid": 42,
                "process_start_time": 99, "containment_id": "job:one",
                "candidate_digest": candidate, "exit_code": None,
            }},
        ])
        with mock.patch("obveri.run_command.time.sleep"):
            outcome, status = _reconcile(client, "lease-x", candidate)
        ids = [call["request_id"] for call in client.calls]
        self.assertEqual(outcome, "FOUND")
        self.assertEqual(status["pid"], 42)
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(ids[2], ids[3])
        self.assertNotEqual(ids[0], ids[2])

    def test_reconciliation_requires_all_exact_delayed_start_identity(self):
        candidate = "b" * 64
        malformed = {"ok": True, "result": {
            "lease_id": "lease-x", "state": "ACTIVE", "classification": "MATCH", "pid": 42,
            "containment_id": "job:one", "candidate_digest": candidate,
        }}
        outcome, status = _reconcile(ScriptedClient([malformed]), "lease-x", candidate, attempts=1)
        self.assertEqual((outcome, status), ("UNRESOLVED", malformed["result"]))

    def test_three_authority_absences_are_proven_absent(self):
        absent = {"ok": False, "error": {"code": "AUTHORITY_UNAVAILABLE"}}
        client = ScriptedClient([absent, absent, absent])
        with mock.patch("obveri.run_command.time.sleep"):
            self.assertEqual(_reconcile(client, "lease-x", "c" * 64), ("ABSENT", None))
        self.assertEqual(len({call["request_id"] for call in client.calls}), 3)

    def test_recovered_exited_and_closed_are_identity_bound_started_states(self):
        candidate = "d" * 64
        for state in ("EXITED", "CLOSED"):
            response = {"ok": True, "result": {
                "lease_id": "lease-x", "state": state, "classification": "EXITED" if state == "EXITED" else "TERMINAL",
                "pid": 42, "process_start_time": 99, "containment_id": "job:one",
                "candidate_digest": candidate, "exit_code": 7 if state == "EXITED" else None,
            }}
            with self.subTest(state=state):
                outcome, status = _reconcile(ScriptedClient([response]), "lease-x", candidate, attempts=1)
                self.assertEqual(outcome, "FOUND")
                self.assertEqual(status["state"], state)

    def test_lease_mismatch_and_malformed_response_never_recover_identity(self):
        candidate = "e" * 64
        wrong = {"ok": True, "result": {"lease_id": "lease-other", "state": "ACTIVE", "classification": "MATCH",
                 "pid": 42, "process_start_time": 99, "containment_id": "job:one", "candidate_digest": candidate}}
        self.assertEqual(_reconcile(ScriptedClient([wrong]), "lease-x", candidate, attempts=1)[0], "UNRESOLVED")
        with self.assertRaisesRegex(BrokerResponseError, "MALFORMED_RESPONSE"):
            _call_exact(ScriptedClient([{"unexpected": True}]), "request-x", "start", {})

    def test_closeout_transport_ambiguity_reconciles_then_uses_fresh_logical_id(self):
        candidate = "f" * 64
        identity = {"pid": 42, "process_start_time": 99, "containment_id": "job:one"}
        found = {"ok": True, "result": {"lease_id": "lease-x", "state": "EXITED", "classification": "EXITED",
                 **identity, "candidate_digest": candidate, "exit_code": 0}}
        closed = {"ok": True, "result": {"lease_id": "lease-x", "state": "CLOSED", **identity,
                  "candidate_digest": candidate, "cleanup_verified": True, "receipt_digest": "a" * 64,
                  "receipt_path": str(Path.cwd() / ("sha256-" + "a" * 64 + ".json"))}}
        client = ScriptedClient([IpcUnavailable("lost"), IpcUnavailable("lost"), found, closed])
        with mock.patch("obveri.run_command.time.sleep"):
            result = _closeout_reconciled(client, "lease-x", candidate, identity, attempts=2)
        self.assertEqual(result["state"], "CLOSED")
        closeout_ids = [call["request_id"] for call in client.calls if call["action"] == "closeout"]
        self.assertEqual(closeout_ids[0], closeout_ids[1])
        self.assertNotEqual(closeout_ids[1], closeout_ids[2])

    def test_direct_missing_and_quarantined_are_classified_before_started_state_gate(self):
        candidate = "a" * 64
        identity = {"pid": 42, "process_start_time": 99, "containment_id": "job:one"}
        for classification, state, expected in (
            ("MISSING", "MISSING", "POLL_MISSING"),
            ("MISMATCH", "QUARANTINED", "POLL_QUARANTINED"),
        ):
            status = {"lease_id": "lease-x", "candidate_digest": candidate, **identity,
                      "classification": classification, "state": state, "exit_code": None}
            with self.subTest(classification=classification):
                self.assertEqual(_poll_classification(status, candidate, "lease-x", identity), expected)
        forged = {"lease_id": "lease-other", "candidate_digest": candidate, **identity,
                  "classification": "MISSING", "state": "MISSING", "exit_code": None}
        self.assertEqual(_poll_classification(forged, candidate, "lease-x", identity), "POLL_IDENTITY_MISMATCH")

    def test_keyboard_interrupt_during_unresolved_closeout_keeps_interrupt_code(self):
        candidate = "b" * 64
        identity = {"pid": 42, "process_start_time": 99, "containment_id": "job:one"}
        unavailable = {"ok": False, "error": {"code": "AUTHORITY_UNAVAILABLE"}}
        client = ScriptedClient([KeyboardInterrupt(), unavailable, unavailable, unavailable])
        with mock.patch("obveri.run_command.time.sleep"), self.assertRaises(LifecycleFault) as caught:
            _closeout_reconciled(client, "lease-x", candidate, identity, attempts=1)
        self.assertEqual(caught.exception.code, "INTERRUPT_CLEANUP_UNVERIFIED")


class RunSchemaTests(unittest.TestCase):
    def context(self, directory: Path):
        return {
            "run_id": "run-x", "lease_id": "lease-x", "locator": directory / "locator.json",
            "result": directory / "events.jsonl", "invoked_at": "2026-01-01T00:00:00.000Z",
            "timezone_offset": 0, "repository_id": "sha256:" + "0" * 64,
            "client_id": None, "template_id": None, "workload_category": None,
            "concurrency_scenario": None, "schedule": [0],
        }

    def test_event_rejects_every_additional_property_at_top_and_nested_levels(self):
        with tempfile.TemporaryDirectory() as directory:
            event = _event_base(self.context(Path(directory)))
            event.update(event="initialized", stage="initialization", outcome="initializing")
            self.assertEqual(set(event), EVENT_KEYS)
            validate_run_document("event", event)
            extended = dict(event, surprise=True)
            with self.assertRaisesRegex(ValueError, "shape"):
                validate_run_document("event", extended)
            observed = dict(event)
            observed["cleanup_observations"] = [{
                "offset_seconds": 0, "elapsed_ms": 0.1, "observed_at": "2026-01-01T00:00:00.000Z",
                "pid_absent": True, "declared_ports_bindable": True, "surprise": True,
            }]
            with self.assertRaisesRegex(ValueError, "observation shape"):
                validate_run_document("event", observed)

    def test_started_event_exposes_full_authoritative_resource_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(Path(directory))
            context.update(
                active_at="2026-01-01T00:00:00.000Z", start_source="direct", start_latency_ms=1.0,
                pid=42, identity={"pid": 42, "process_start_time": 99, "containment_id": "job:one"},
                candidate="a" * 64, executable=str(Path(directory) / "python.exe"),
            )
            event = _event_base(context)
            event.update(event="started", stage="start", outcome="running")
            validate_run_document("event", event)
            self.assertEqual(
                {key: event[key] for key in ("pid", "process_start_time", "containment_id")},
                context["identity"],
            )
            for key in ("process_start_time", "containment_id"):
                forged = dict(event)
                forged[key] = None
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "started state matrix"):
                    validate_run_document("event", forged)

    def test_boolean_pid_is_rejected_for_every_document(self):
        document = {key: None for key in __import__("obveri.run_command", fromlist=["PRECHECK_KEYS"]).PRECHECK_KEYS}
        document["wrapper_pid"] = True
        with self.assertRaisesRegex(ValueError, "wrapper_pid"):
            validate_run_document("precheck", document)

    def test_probe_findings_are_rejected_table_driven(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            context = self.context(root)
            initialized = _event_base(context)
            initialized.update(event="initialized", stage="initialization", outcome="initializing")
            cases = {
                "repository grammar": ("repository_id", "sha256:" + "A" * 64),
                "candidate grammar": ("candidate_digest", "not-a-digest"),
                "executable suffix": ("resolved_executable", str(root / "tool.cmd")),
                "infinite latency": ("start_latency_ms", float("inf")),
                "source enum": ("start_evidence_source", "guessed"),
                "metadata grammar": ("client_id", "contains space"),
                "workload enum": ("workload_category", "forever"),
                "concurrency relationship": ("concurrency_scenario_id", "scenario-x"),
            }
            for name, (key, bad) in cases.items():
                forged = dict(initialized)
                forged[key] = bad
                with self.subTest(name=name), self.assertRaises(ValueError):
                    validate_run_document("event", forged)

            precheck = _precheck(RunBlocked("PATH_INVALID", "path", "invalid_path", "fixed"),
                                 "2026-01-01T00:00:00.000Z")
            for key, bad in (("stage", "context"), ("termination_reason", "other"),
                             ("outcome", "runtime_failed")):
                forged = json.loads(json.dumps(precheck))
                forged[key] = bad
                with self.subTest(precheck=key), self.assertRaises(ValueError):
                    validate_run_document("precheck", forged)
            forged = json.loads(json.dumps(precheck))
            forged["error"]["remediation_key"] = "retry"
            with self.assertRaises(ValueError):
                validate_run_document("precheck", forged)

    def test_cleanup_false_cannot_encode_complete_success(self):
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(Path(directory))
            context.update(active_at="2026-01-01T00:00:00.000Z", start_source="direct",
                           start_latency_ms=1.0, pid=42, candidate="a" * 64,
                           identity={"pid": 42, "process_start_time": 99, "containment_id": "job:one"},
                           executable=str(Path(directory) / "python.exe"),
                           anchor_at="2026-01-01T00:00:00.000Z")
            event, _ = normalize_lifecycle_error(
                context, "POLL_MISSING", observations=[{
                    "offset_seconds": 0, "elapsed_ms": 0.1,
                    "observed_at": "2026-01-01T00:00:00.000Z",
                    "pid_absent": False, "declared_ports_bindable": True,
                }]
            )
            event["cleanup_observations"][0]["pid_absent"] = True
            with self.assertRaisesRegex(ValueError, "cleanup-false"):
                validate_run_document("event", event)

    def test_lifecycle_error_table_is_exhaustive_and_normalized(self):
        expected = {
            "CANDIDATE_DRIFT", "PORT_OWNED_UNKNOWN", "START_POLICY_DENIED", "BROKER_STARTUP_FAILED",
            "START_RECONCILED_ABSENT", "START_RECONCILIATION_UNRESOLVED", "POLL_AUTHORITY_UNAVAILABLE",
            "POLL_IDENTITY_MISMATCH", "POLL_MISSING", "POLL_QUARANTINED", "CLOSEOUT_AUTHORITY_UNAVAILABLE",
            "CLOSEOUT_RECEIPT_INVALID", "POST_CLEANUP_OBSERVATION_FAILED", "INTERRUPT_BEFORE_START_UNRESOLVED",
            "INTERRUPT_CLEANUP_UNVERIFIED", "SHUTDOWN_UNVERIFIED_BEFORE_CHILD", "SHUTDOWN_UNVERIFIED_AFTER_CHILD",
            "INTERNAL_ERROR_CANDIDATE", "INTERNAL_ERROR_BROKER", "INTERNAL_ERROR_START",
            "INTERNAL_ERROR_AFTER_CLEAN_CLOSE",
        }
        self.assertEqual(set(LIFECYCLE_ERRORS), expected)
        for code, (stage, outcome, reason, started, cleanup) in LIFECYCLE_ERRORS.items():
            with self.subTest(code=code):
                self.assertIn(stage, {"candidate", "broker", "start", "poll", "closeout", "shutdown"})
                self.assertIn(outcome, {"policy_blocked", "evidence_blocked", "runtime_failed"})
                self.assertIs(type(started), bool)
                self.assertIn(cleanup, {None, False, True})
                self.assertTrue(reason)

    def test_every_lifecycle_row_is_validated_positive_and_negative(self):
        codes = [
            "CANDIDATE_DRIFT", "PORT_OWNED_UNKNOWN", "START_POLICY_DENIED", "BROKER_STARTUP_FAILED",
            "START_RECONCILED_ABSENT", "START_RECONCILIATION_UNRESOLVED", "POLL_AUTHORITY_UNAVAILABLE",
            "POLL_IDENTITY_MISMATCH", "POLL_MISSING", "POLL_QUARANTINED", "CLOSEOUT_AUTHORITY_UNAVAILABLE",
            "CLOSEOUT_RECEIPT_INVALID", "POST_CLEANUP_OBSERVATION_FAILED", "INTERRUPT_BEFORE_START_UNRESOLVED",
            "INTERRUPT_CLEANUP_UNVERIFIED", "SHUTDOWN_UNVERIFIED_BEFORE_CHILD", "SHUTDOWN_UNVERIFIED_AFTER_CHILD",
            "INTERNAL_ERROR_CANDIDATE", "INTERNAL_ERROR_BROKER", "INTERNAL_ERROR_START", "INTERNAL_ERROR_AFTER_CLEAN_CLOSE",
        ]
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(Path(directory))
            context.update(
                active_at="2026-01-01T00:00:00.000Z", start_source="direct", start_latency_ms=1.0,
                pid=42, candidate="a" * 64, executable=str(Path(directory) / "python.exe"),
                identity={"pid": 42, "process_start_time": 99, "containment_id": "job:one"},
            )
            receipt = {"receipt_path": str(Path(directory) / ("sha256-" + "b" * 64 + ".json")), "receipt_digest": "b" * 64}
            for code in codes:
                with self.subTest(code=code):
                    row = LIFECYCLE_ERRORS[code]
                    cleanup = row[4]
                    context["anchor_at"] = "2026-01-01T00:00:00.000Z" if cleanup is True or code == "POST_CLEANUP_OBSERVATION_FAILED" else None
                    observations = None if cleanup is None else []
                    if cleanup is True:
                        observations = [{"offset_seconds": 0, "elapsed_ms": 0.1, "observed_at": "2026-01-01T00:00:00.000Z", "pid_absent": True, "declared_ports_bindable": True}]
                    event, _ = normalize_lifecycle_error(context, code, receipt=receipt, observations=observations)
                    validate_run_document("event", event)
                    forged = dict(event)
                    forged["stage"] = "poll" if event["stage"] != "poll" else "start"
                    with self.assertRaises(ValueError):
                        validate_run_document("event", forged)


class TerminalPersistenceTests(unittest.TestCase):
    def fixture(self, root: Path):
        result, locator = root / "events.jsonl", root / "locator.json"
        context = {
            "run_id": "run-x", "lease_id": "lease-x", "locator": locator, "result": result,
            "invoked_at": "2026-01-01T00:00:00.000Z", "timezone_offset": 0,
            "repository_id": "sha256:" + "0" * 64, "client_id": None, "template_id": None,
            "workload_category": None, "concurrency_scenario": None, "schedule": [0],
        }
        initialized = _event_base(context)
        initialized.update(event="initialized", stage="initialization", outcome="initializing")
        result.write_bytes(_canonical(initialized, newline=True))
        locator_body = {
            "schema_version": 1, "record_type": "obveri_run_locator", "wrapper_pid": os.getpid(),
            "run_id": "run-x", "lease_id": "lease-x", "phase": "initialized",
            "invoked_at": context["invoked_at"], "updated_at": context["invoked_at"],
            "locator_path": str(locator), "intended_run_directory": str(root),
            "intended_result_jsonl": str(result), "result_jsonl": str(result),
            "evidence_path": str(result), "receipt_path": None, "terminal_event": None, "error": None,
        }
        locator.write_bytes(_canonical(locator_body, newline=True))
        terminal, _ = normalize_lifecycle_error(context, "BROKER_STARTUP_FAILED")
        return result, locator, terminal

    def test_append_and_locator_retries_never_duplicate_terminal(self):
        import obveri.run_command as module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            result, locator, terminal = self.fixture(root)
            real_append, calls = module._append_event, []

            def fail_after_write(*args, **kwargs):
                real_append(*args, **kwargs)
                calls.append("append")
                raise OSError("fsync result failed")

            with mock.patch("obveri.run_command._append_event", side_effect=fail_after_write):
                ok, _ = _persist_terminal(
                    result=result, terminal=terminal, result_token=_ownership_token(result),
                    locator=locator, locator_token=_ownership_token(locator),
                    locator_parent_token=_ownership_token(root),
                )
            self.assertTrue(ok)
            rows = [json.loads(line) for line in result.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([row["event"] for row in rows], ["initialized", "failed"])
            self.assertEqual(calls, ["append"])
            self.assertEqual(json.loads(locator.read_text(encoding="utf-8"))["phase"], "terminal")

    def test_persistent_append_fsync_locator_and_combined_failures_fail_closed(self):
        import obveri.run_command as module
        cases = ("append", "fsync", "locator", "both")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve(strict=True)
                result, locator, terminal = self.fixture(root)
                patches = []
                if case in {"append", "both"}:
                    patches.append(mock.patch("obveri.run_command._append_event", side_effect=OSError("append failed")))
                if case == "fsync":
                    patches.append(mock.patch("obveri.run_command.os.fsync", side_effect=OSError("fsync failed")))
                if case in {"locator", "both"}:
                    patches.append(mock.patch("obveri.run_command._replace_json", side_effect=OSError("replace failed")))
                for active in patches:
                    active.start()
                try:
                    ok, _ = _persist_terminal(
                        result=result, terminal=terminal, result_token=_ownership_token(result),
                        locator=locator, locator_token=_ownership_token(locator),
                        locator_parent_token=_ownership_token(root),
                    )
                finally:
                    for active in reversed(patches):
                        active.stop()
                self.assertFalse(ok)
                rows = [json.loads(line) for line in result.read_text(encoding="utf-8").splitlines()]
                self.assertLessEqual(sum(row["event"] in {"failed", "blocked", "completed"} for row in rows), 1)
                self.assertEqual(json.loads(locator.read_text(encoding="utf-8"))["phase"], "initialized")


class InitializationEvidenceTests(unittest.TestCase):
    def test_creation_identity_uses_windows_birthtime_with_legacy_fallback(self):
        with mock.patch("obveri.run_command.os.name", "nt"):
            self.assertEqual(
                _creation_identity(SimpleNamespace(st_birthtime_ns=11, st_ctime_ns=22)),
                11,
            )
            self.assertEqual(_creation_identity(SimpleNamespace(st_ctime_ns=22)), 22)
        with mock.patch("obveri.run_command.os.name", "posix"):
            self.assertEqual(_creation_identity(SimpleNamespace(st_ctime_ns=22)), 0)

    def test_path_binding_bind_intentionally_advances_after_atomic_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve(strict=True) / "locator.json"
            path.write_bytes(b"first")
            bindings = _PathBindings.capture([path])
            old = bindings.tokens[path]
            replacement = path.with_suffix(".tmp")
            replacement.write_bytes(b"second")
            os.replace(replacement, path)
            with self.assertRaisesRegex(RunBlocked, "replaced after preflight"):
                bindings.require("stale", path)
            advanced = bindings.bind(path)
            self.assertNotEqual(old, advanced)
            bindings.require("advanced", path)

    @unittest.skipUnless(sys.platform == "win32", "Windows file identity contract")
    def test_owned_partial_result_is_removed_but_replaced_leaf_is_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            locator = root / "locator.json"
            run_dir = root / "run"
            run_dir.mkdir()
            result = run_dir / "events.jsonl"
            result.write_text("partial", encoding="utf-8")
            locator.write_text("{}", encoding="utf-8")
            foreign = run_dir / "foreign.tmp"
            foreign.write_text("ours initially", encoding="utf-8")
            created = [locator, run_dir, result, foreign]
            owned = {path: _ownership_token(path) for path in created}
            foreign.unlink()
            foreign.write_text("replacement", encoding="utf-8")
            context = {
                "run_id": "run-x", "lease_id": "lease-x", "invoked_at": "2026-01-01T00:00:00.000Z",
                "run_dir": run_dir, "result": result,
            }
            _record_initialization_blocked(locator=locator, context=context, created=created, owned=owned)
            self.assertFalse(result.exists())
            self.assertEqual(foreign.read_text(encoding="utf-8"), "replacement")
            locator_body = json.loads(locator.read_text(encoding="utf-8"))
            self.assertEqual(locator_body["phase"], "initialization_blocked")
            evidence = json.loads(Path(locator_body["evidence_path"]).read_text(encoding="utf-8"))
            self.assertIn(str(result), evidence["rollback"]["removed"])
            self.assertIn(str(foreign), evidence["rollback"]["retained"])

    @unittest.skipUnless(sys.platform == "win32", "Windows file identity contract")
    def test_parent_and_leaf_replacement_races_fail_closed_without_overwriting_foreign_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            parent = root / "parent"
            parent.mkdir()
            parent_token = _ownership_token(parent)
            displaced = root / "displaced"
            parent.rename(displaced)
            parent.mkdir()
            with self.assertRaisesRegex(RunBlocked, "storage parent changed"):
                _exclusive_json(parent / "evidence.json", {"ours": True}, parent_token=parent_token)
            self.assertFalse((parent / "evidence.json").exists())

            result = parent / "events.jsonl"
            result.write_text("original", encoding="utf-8")
            token = _ownership_token(result)
            result.unlink()
            result.write_text("foreign", encoding="utf-8")
            with self.assertRaisesRegex(RunBlocked, "authoritative evidence was replaced"):
                _replace_json(result, {"ours": True}, expected_token=token)
            self.assertEqual(result.read_text(encoding="utf-8"), "foreign")

    def test_locator_and_result_exclusive_creation_collisions_preserve_existing_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            for name in ("locator.json", "events.jsonl"):
                path = root / name
                path.write_bytes(b"foreign")
                with self.subTest(name=name), self.assertRaises(FileExistsError):
                    _exclusive_json(path, {"ours": True})
                self.assertEqual(path.read_bytes(), b"foreign")

    def test_reparse_leaf_is_rejected_where_platform_can_create_one(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            target = root / "target.txt"
            target.write_text("target", encoding="utf-8")
            link = root / "link.txt"
            try:
                link.symlink_to(target)
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            with self.assertRaisesRegex(RunBlocked, "reparse"):
                _direct(link, kind="test evidence")


@unittest.skipUnless(sys.platform == "win32", "native persisted orchestration faults")
class NativeFaultPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name).resolve(strict=True)
        self.local = self.root / "local"
        self.storage = self.root / "storage"
        self.runtime = self.root / "runtime"
        for path in (self.local, self.storage, self.runtime):
            path.mkdir()
        self.arguments = SimpleNamespace(
            child_argv=[sys.executable, "-c", "pass"], actor="agent:test", session="session:test",
            client_id=None, template_id=None, concurrency_scenario=None, workload_category=None,
            port=[], cleanup_observe_seconds="0", registry=str(self.storage / "resources.db"),
            runtime_root=str(self.runtime), result_jsonl=None,
        )

    def invoke(self, *, fault_hook=None):
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(self.local)}):
            code = run_command(self.arguments, stderr=stream, _fault_hook=fault_hook)
        event_paths = list(self.runtime.glob("*/events.v1.jsonl"))
        self.assertEqual(len(event_paths), 1)
        rows = [json.loads(line) for line in event_paths[0].read_text(encoding="utf-8").splitlines()]
        return code, rows, stream.getvalue()

    def test_late_keyboard_interrupt_after_verified_close_is_completed_and_interrupted(self):
        fired = []

        def interrupt_after_observation(label, payload):
            if label == "after_cleanup_observations":
                self.assertTrue(payload["cleanup_verified"])
                fired.append(label)
                raise KeyboardInterrupt()

        code, rows, _ = self.invoke(fault_hook=interrupt_after_observation)

        self.assertEqual(fired, ["after_cleanup_observations"])
        self.assertEqual(code, 130)
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
        terminal = rows[-1]
        self.assertEqual(
            (terminal["outcome"], terminal["termination_reason"]),
            ("interrupted", "user_interrupt"),
        )
        self.assertTrue(terminal["cleanup_verified"])
        self.assertIsNone(terminal["error"])
        self.assertIsNotNone(terminal["receipt_path"])

    def test_late_non_interrupt_fault_after_verified_close_remains_runtime_failure(self):
        def fail_after_observation(label, payload):
            if label == "after_cleanup_observations":
                self.assertTrue(payload["cleanup_verified"])
                raise RuntimeError("injected late fault")

        code, rows, _ = self.invoke(fault_hook=fail_after_observation)

        self.assertEqual(code, 1)
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "failed"])
        terminal = rows[-1]
        self.assertEqual(terminal["error"]["code"], "INTERNAL_ERROR_AFTER_CLEAN_CLOSE")
        self.assertEqual(terminal["termination_reason"], "internal_error_after_clean_close")
        self.assertTrue(terminal["cleanup_verified"])
        self.assertIsNotNone(terminal["receipt_path"])

    def test_late_interrupt_without_terminal_stream_forces_uncertainty_exit(self):
        def remove_stream_then_interrupt(label, payload):
            if label == "after_cleanup_observations":
                self.assertTrue(payload["cleanup_verified"])
                event_paths = list(self.runtime.glob("*/events.v1.jsonl"))
                self.assertEqual(len(event_paths), 1)
                event_paths[0].unlink()
                raise KeyboardInterrupt()

        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(self.local)}), \
             mock.patch("obveri.run_command.force_process_exit") as forced:
            code = run_command(self.arguments, stderr=stream, _fault_hook=remove_stream_then_interrupt)

        self.assertEqual(code, 2)
        forced.assert_called_once_with(2)
        self.assertEqual(list(self.runtime.glob("*/events.v1.jsonl")), [])

    def test_existing_authoritative_path_substitution_matrix_fails_closed(self):
        """Exercise the real preflight-to-use hook, not just token helpers."""
        cases = ("runtime-root", "registry", "journal", "result-parent", "result-leaf")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve(strict=True)
                local, storage, runtime = root / "local", root / "storage", root / "runtime"
                for path in (local, storage, runtime):
                    path.mkdir()
                registry = storage / "resources.db"
                if case in {"registry", "journal"}:
                    registry.write_bytes(b"original-registry")
                sidecar = Path(str(registry) + "-journal")
                if case == "journal":
                    sidecar.write_bytes(b"original-sidecar")
                result_parent = root / "result-parent"
                result_parent.mkdir()
                result = result_parent / "events.jsonl"
                marker = root / "child-ran"
                arguments = SimpleNamespace(
                    child_argv=[sys.executable, "-c", f"from pathlib import Path;Path({str(marker)!r}).write_bytes(b'bad')"],
                    actor="agent:test", session="session:test", client_id=None, template_id=None,
                    concurrency_scenario=None, workload_category=None, port=[], cleanup_observe_seconds="0",
                    registry=str(registry), runtime_root=str(runtime),
                    result_jsonl=str(result) if case in {"result-parent", "result-leaf"} else None,
                )
                foreign = b"foreign-" + case.encode("ascii")
                fired = []

                def substitute(label):
                    target = expected = None
                    if case == "runtime-root" and label == "before-existing-runtime-root-use":
                        target, expected = runtime, "directory"
                    elif case == "registry" and label == "before-registry-open":
                        target, expected = registry, "file"
                    elif case == "journal" and label == "before-registry-open":
                        target, expected = sidecar, "file"
                    elif case == "result-parent" and label == "before-explicit-result-create":
                        target, expected = result_parent, "directory"
                    elif case == "result-leaf" and label == "before-explicit-result-create":
                        result.write_bytes(foreign)
                        fired.append(label)
                        return
                    else:
                        return
                    displaced = target.with_name(target.name + "-displaced")
                    target.rename(displaced)
                    if expected == "directory":
                        target.mkdir()
                        (target / "foreign.bin").write_bytes(foreign)
                    else:
                        target.write_bytes(foreign)
                    fired.append(label)

                stream = io.StringIO()
                with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                     mock.patch("obveri.run_command._path_use_hook", side_effect=substitute):
                    code = run_command(arguments, stderr=stream)

                self.assertEqual(code, 2)
                self.assertEqual(len(fired), 1)
                self.assertFalse(marker.exists())
                if case in {"runtime-root", "result-parent"}:
                    target = runtime if case == "runtime-root" else result_parent
                    self.assertEqual((target / "foreign.bin").read_bytes(), foreign)
                elif case == "result-leaf":
                    self.assertEqual(result.read_bytes(), foreign)
                else:
                    target = registry if case == "registry" else sidecar
                    self.assertEqual(target.read_bytes(), foreign)
                locators = list(local.glob("obveri-run-*.v1.json"))
                self.assertEqual(len(locators), 1)
                locator_body = json.loads(locators[0].read_text(encoding="utf-8"))
                self.assertIn(locator_body["phase"], {"initialization_blocked", "terminal"})
                self.assertTrue(Path(locator_body["evidence_path"]).exists())

    def test_locator_atomic_replacement_rebinds_and_normal_run_succeeds(self):
        observed = []
        locator = self.local / f"obveri-run-{os.getpid()}.v1.json"

        def observe_replacement(label):
            if label == "before-candidate-rehash":
                observed.append(_ownership_token(locator))

        with mock.patch("obveri.run_command._path_use_hook", side_effect=observe_replacement):
            code, rows, _ = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual(len(observed), 1)
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
        self.assertNotEqual(_ownership_token(locator), observed[0])
        self.assertEqual(json.loads(locator.read_text(encoding="utf-8"))["phase"], "terminal")

    def test_terminal_missing_and_quarantined_never_call_closeout_transport(self):
        import obveri.run_command as module
        for classification, state, expected in (
            ("MISSING", "MISSING", "POLL_MISSING"),
            ("MISMATCH", "QUARANTINED", "POLL_QUARANTINED"),
        ):
            with self.subTest(classification=classification):
                captured = {}
                real_call = module._call_exact

                def terminal_poll(client, request_id, action, payload, **kwargs):
                    if action == "start":
                        captured.update(real_call(client, request_id, action, payload, **kwargs))
                        return dict(captured)
                    if action in {"probe", "status"} and captured:
                        return {
                            "lease_id": captured["lease_id"], "candidate_digest": captured["candidate_digest"],
                            "pid": captured["pid"], "process_start_time": captured["process_start_time"],
                            "containment_id": captured["containment_id"], "classification": classification,
                            "state": "ACTIVE" if action == "probe" else state, "exit_code": None,
                        }
                    return real_call(client, request_id, action, payload, **kwargs)

                self.arguments.child_argv = [sys.executable, "-c", "import time;time.sleep(30)"]
                with mock.patch("obveri.run_command._call_exact", side_effect=terminal_poll), \
                     mock.patch("obveri.run_command._closeout_reconciled") as closeout:
                    code, rows, framing = self.invoke()
                self.assertEqual(code, 2)
                closeout.assert_not_called()
                self.assertEqual([row["event"] for row in rows], ["initialized", "started", "blocked"])
                self.assertEqual(rows[-1]["error"]["code"], expected)
                self.assertFalse(rows[-1]["cleanup_verified"])
                self.assertEqual(json.loads((self.local / f"obveri-run-{os.getpid()}.v1.json").read_text())["phase"], "terminal")
                self.assertNotIn("password=", framing.casefold())
                for path in self.runtime.iterdir():
                    if path.is_dir():
                        import shutil
                        shutil.rmtree(path)
                for path in self.local.glob("obveri-run-*.v1.json"):
                    path.unlink()
                for suffix in ("", "-journal", "-wal", "-shm"):
                    Path(str(self.storage / "resources.db") + suffix).unlink(missing_ok=True)

    def test_poll_uses_probe_then_durable_status_for_terminal_evidence(self):
        import obveri.run_command as module

        real_call = module._call_exact
        observed = []

        def capture(client, request_id, action, payload, **kwargs):
            result = real_call(client, request_id, action, payload, **kwargs)
            if action in {"probe", "status"}:
                observed.append((action, result.get("classification")))
            return result

        self.arguments.child_argv = [
            sys.executable,
            "-c",
            "import time;time.sleep(0.15)",
        ]
        with mock.patch("obveri.run_command._call_exact", side_effect=capture):
            code, rows, _ = self.invoke()

        self.assertEqual(code, 0)
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
        self.assertTrue(observed)
        self.assertEqual(observed[0][0], "probe")
        terminal_index = next(
            index
            for index, item in enumerate(observed)
            if item == ("probe", "EXITED")
        )
        self.assertEqual(observed[terminal_index + 1], ("status", "EXITED"))
        self.assertTrue(all(action == "probe" for action, _ in observed[: terminal_index + 1]))

    def test_poll_backoff_is_bounded_at_one_second(self):
        import obveri.run_command as module

        delay = 0.05
        observed = []
        for _ in range(6):
            delay = module._next_poll_delay(delay)
            observed.append(delay)

        self.assertEqual(observed, [0.1, 0.2, 0.4, 0.8, 1.0, 1.0])

    def test_wrapper_runtime_errors_in_poll_and_closeout_reconcile_to_exact_completion(self):
        import obveri.run_command as module
        real_call = module._call_exact
        injected = {"status": False, "closeout": False}

        def ambiguous_once(client, request_id, action, payload, **kwargs):
            if action in injected and not injected[action]:
                injected[action] = True
                raise RuntimeError(f"arbitrary {action} ambiguity")
            return real_call(client, request_id, action, payload, **kwargs)

        with mock.patch("obveri.run_command._call_exact", side_effect=ambiguous_once):
            code, rows, framing = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual(injected, {"status": True, "closeout": True})
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
        self.assertTrue(rows[-1]["cleanup_verified"])
        self.assertIsNotNone(rows[-1]["receipt_path"])
        self.assertEqual(framing.count("OBVERI_EVENT_V1\t"), 2)

    def test_locator_collision_is_preflight_only_and_preserves_foreign_bytes(self):
        locator = self.local / f"obveri-run-{os.getpid()}.v1.json"
        locator.write_bytes(b"foreign-locator")
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(self.local)}):
            code = run_command(self.arguments, stderr=stream)
        self.assertEqual(code, 2)
        self.assertEqual(locator.read_bytes(), b"foreign-locator")
        self.assertEqual(list(self.runtime.iterdir()), [])
        diagnostics = [line for line in stream.getvalue().splitlines() if line.startswith("OBVERI_PRECHECK_V1\t")]
        self.assertEqual(len(diagnostics), 1)
        self.assertEqual(json.loads(diagnostics[0].split("\t", 1)[1])["error"]["code"], "LOCATOR_COLLISION")

    def test_post_locator_result_creation_failure_persists_blocked_locator_and_rollback(self):
        real_open = os.open
        def fail_result(path, flags, *args, **kwargs):
            if Path(path).name == "events.v1.jsonl" and flags & os.O_EXCL:
                raise OSError("secret=TOP-SECRET injected result failure")
            return real_open(path, flags, *args, **kwargs)
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(self.local)}), \
             mock.patch("obveri.run_command.os.open", side_effect=fail_result):
            code = run_command(self.arguments, stderr=stream)
        self.assertEqual(code, 2)
        locators = list(self.local.glob("obveri-run-*.v1.json"))
        self.assertEqual(len(locators), 1)
        locator = json.loads(locators[0].read_text(encoding="utf-8"))
        self.assertEqual(locator["phase"], "initialization_blocked")
        self.assertEqual(locator["terminal_event"], "initialization_blocked")
        self.assertNotIn("TOP-SECRET", json.dumps(locator) + stream.getvalue())
        evidence = Path(locator["evidence_path"])
        self.assertTrue(evidence.is_file())
        body = json.loads(evidence.read_text(encoding="utf-8"))
        self.assertTrue(body["rollback"]["attempted"])
        self.assertFalse(Path(locator["intended_result_jsonl"]).exists())

    def test_broker_startup_failure_is_persisted_and_secret_safe(self):
        def failed_owner(registry, run_dir, ready, stop):
            ready.put((False, RuntimeError("token=TOP-SECRET")))
        with mock.patch("obveri.run_command._owner", side_effect=failed_owner):
            code, rows, framing = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual([row["event"] for row in rows], ["initialized", "failed"])
        self.assertEqual(rows[-1]["error"]["code"], "BROKER_STARTUP_FAILED")
        self.assertNotIn("TOP-SECRET", json.dumps(rows) + framing)

    def test_candidate_drift_and_hash_exception_have_exact_persisted_normalization(self):
        for fault, expected, expected_exit in (
            (("a" * 64, "b" * 64), "CANDIDATE_DRIFT", 2),
            (("a" * 64, RuntimeError("password=TOP-SECRET")), "INTERNAL_ERROR_CANDIDATE", 1),
        ):
            with self.subTest(expected=expected):
                with mock.patch("obveri.run_command.candidate_digest", side_effect=fault):
                    code, rows, framing = self.invoke()
                self.assertEqual(code, expected_exit)
                self.assertEqual(rows[-1]["error"]["code"], expected)
                self.assertEqual([row["event"] for row in rows], ["initialized", rows[-1]["event"]])
                self.assertNotIn("TOP-SECRET", json.dumps(rows) + framing)
                for path in self.runtime.iterdir():
                    if path.is_dir():
                        import shutil
                        shutil.rmtree(path)
                for path in self.local.glob("obveri-run-*.v1.json"):
                    path.unlink()
                for suffix in ("", "-journal", "-wal", "-shm"):
                    Path(str(self.storage / "resources.db") + suffix).unlink(missing_ok=True)

    def test_real_tracked_source_mutation_between_digest_a_and_b_blocks_before_child(self):
        from obveri.candidate import candidate_digest as real_candidate_digest

        repository = self.root / "isolated-repository"
        repository.mkdir()
        source = repository / "tracked.py"
        original = b"VALUE = 'A'\n"
        source.write_bytes(original)
        subprocess.run(["git", "init", "-q"], cwd=repository, check=True)
        subprocess.run(["git", "add", "--", source.name], cwd=repository, check=True)
        marker = self.root / "child-must-not-run"
        self.arguments.child_argv = [sys.executable, "-c", f"from pathlib import Path;Path({str(marker)!r}).write_text('bad')"]
        calls = 0

        def hash_then_mutate(path):
            nonlocal calls
            digest = real_candidate_digest(path)
            calls += 1
            if calls == 1:
                source.write_bytes(b"VALUE = 'B'\n")
            return digest

        try:
            with mock.patch("obveri.run_command.Path.cwd", return_value=repository), \
                 mock.patch("obveri.run_command.candidate_digest", side_effect=hash_then_mutate):
                code, rows, _ = self.invoke()
            self.assertEqual(code, 2)
            self.assertEqual(calls, 2)
            self.assertEqual([row["event"] for row in rows], ["initialized", "blocked"])
            self.assertEqual(rows[-1]["error"]["code"], "CANDIDATE_DRIFT")
            self.assertIsNone(rows[-1]["pid"])
            self.assertFalse(marker.exists())
            self.assertIsNone(rows[-1]["receipt_path"])
        finally:
            source.write_bytes(original)
        self.assertEqual(source.read_bytes(), original)

    def test_shutdown_failure_overrides_candidate_drift_after_real_broker_join(self):
        real_shutdown = _shutdown
        def unverified_after_join(*args, **kwargs):
            result = real_shutdown(*args, **kwargs)
            self.assertTrue(result.verified)
            return ShutdownResult(False, False, True)
        with mock.patch("obveri.run_command.candidate_digest", side_effect=("a" * 64, "b" * 64)), \
             mock.patch("obveri.run_command._shutdown", side_effect=unverified_after_join):
            code, rows, _ = self.invoke()
        self.assertEqual(code, 2)
        self.assertEqual(rows[-1]["error"]["code"], "SHUTDOWN_UNVERIFIED_BEFORE_CHILD")

    def test_false_post_cleanup_observation_overrides_success_and_keeps_receipt(self):
        with mock.patch("obveri.run_command._ports_bindable", return_value=False):
            code, rows, _ = self.invoke()
        self.assertEqual(code, 2)
        terminal = rows[-1]
        self.assertEqual(terminal["error"]["code"], "POST_CLEANUP_OBSERVATION_FAILED")
        self.assertEqual(terminal["final_state"], "CLOSED")
        self.assertIsNotNone(terminal["receipt_path"])
        self.assertFalse(terminal["cleanup_verified"])

    def test_late_post_cleanup_observation_is_persisted_without_child_success(self):
        late = [{"offset_seconds": 0, "elapsed_ms": 1001.0, "observed_at": "2026-01-01T00:00:00.000Z",
                 "pid_absent": True, "declared_ports_bindable": True}]
        with mock.patch("obveri.run_command._collect_cleanup_observations",
                        return_value=("2026-01-01T00:00:00.000Z", late, False)):
            code, rows, _ = self.invoke()
        terminal = rows[-1]
        self.assertEqual(code, 2)
        self.assertEqual(terminal["error"]["code"], "POST_CLEANUP_OBSERVATION_FAILED")
        self.assertEqual(terminal["cleanup_observations"], late)
        self.assertIsNone(terminal["child_exit_code"])
        self.assertIsNotNone(terminal["receipt_path"])

    def test_exception_during_observation_retains_attempted_samples_and_receipt(self):
        # Fault only the post-release observation seam.  Patching
        # LocalProcessObserver.observe also affects broker status reconciliation
        # and would fail before the cleanup phase this test is proving.
        with mock.patch("obveri.run_command._ports_bindable", side_effect=RuntimeError("probe failed")):
            code, rows, _ = self.invoke()
        terminal = rows[-1]
        self.assertEqual(code, 2)
        self.assertEqual(terminal["error"]["code"], "POST_CLEANUP_OBSERVATION_FAILED")
        self.assertEqual(terminal["cleanup_observations"], [])
        self.assertIsNone(terminal["child_exit_code"])
        self.assertIsNotNone(terminal["receipt_path"])


@unittest.skipUnless(sys.platform == "win32", "native wrapper fault boundaries")
class NativeWrapperFaultBoundaryTests(unittest.TestCase):
    """Fault the real wrapper/service/action stack at every required boundary."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name).resolve(strict=True)
        self.local = self.root / "local"
        self.storage = self.root / "storage"
        self.runtime = self.root / "runtime"
        for path in (self.local, self.storage, self.runtime):
            path.mkdir()
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        child = (
            "import socket,time;"
            "s=socket.socket();s.bind(('127.0.0.1',%d));s.listen();"
            "time.sleep(0.15);s.close()" % self.port
        )
        self.arguments = SimpleNamespace(
            child_argv=[sys.executable, "-c", child], actor="agent:fault-matrix",
            session="session:fault-matrix", client_id=None, template_id=None,
            concurrency_scenario=None, workload_category=None, port=[self.port],
            cleanup_observe_seconds="0", registry=str(self.storage / "resources.db"),
            runtime_root=str(self.runtime), result_jsonl=None,
        )

    def _assert_boundary(self, target, expected_events, expected_exit, expected_code=None):
        reached = []
        fired = False

        def fault_hook(boundary, detail):
            nonlocal fired
            reached.append((boundary, dict(detail)))
            selected = boundary == target
            if target == "after_response_send":
                selected = selected and detail.get("action") == "start"
            if selected and not fired:
                fired = True
                if target == "after_response_send":
                    raise IpcUnavailable("secret=FAULT-MATRIX response ambiguity")
                raise OSError("secret=FAULT-MATRIX injected boundary fault")

        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(self.local)}):
            exit_code = run_command(self.arguments, stderr=stream, _fault_hook=fault_hook)

        self.assertTrue(fired, f"fault boundary was not reached: {target}")
        event_paths = list(self.runtime.glob("*/events.v1.jsonl"))
        self.assertEqual(len(event_paths), 1)
        rows = [json.loads(line) for line in event_paths[0].read_text(encoding="utf-8").splitlines()]
        self.assertEqual(exit_code, expected_exit)
        self.assertEqual([row["event"] for row in rows], expected_events)
        self.assertEqual(sum(row["event"] in {"completed", "blocked", "failed"} for row in rows), 1)
        terminal = rows[-1]
        if expected_code is None:
            self.assertEqual(terminal["event"], "completed")
            self.assertIsNone(terminal["error"])
            self.assertTrue(terminal["cleanup_verified"])
        else:
            self.assertEqual(terminal["error"]["code"], expected_code)
            self.assertIsNone(terminal["child_exit_code"])
        locator_path = self.local / f"obveri-run-{os.getpid()}.v1.json"
        locator = json.loads(locator_path.read_text(encoding="utf-8"))
        self.assertEqual(locator["phase"], "terminal")
        self.assertEqual(Path(locator["result_jsonl"]), event_paths[0])
        self.assertNotIn("FAULT-MATRIX", stream.getvalue())
        self.assertNotIn("secret=", stream.getvalue().casefold())
        framing = [line for line in stream.getvalue().splitlines() if line.startswith("OBVERI_EVENT_V1\t")]
        self.assertGreaterEqual(len(framing), 1)
        self.assertEqual(json.loads(framing[0].split("\t", 1)[1])["event"], "initialized")
        self.assertIn(target, [name for name, _ in reached])
        if "started" not in expected_events:
            self.assertIsNone(terminal["pid"])
            self.assertIsNone(terminal["child_exit_code"])
        else:
            self.assertIsNotNone(terminal["pid"])
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if LocalProcessObserver().observe(terminal["pid"]) is None:
                    break
                time.sleep(0.02)
            self.assertIsNone(LocalProcessObserver().observe(terminal["pid"]))
        port_probe = socket.socket()
        try:
            port_probe.bind(("127.0.0.1", self.port))
        finally:
            port_probe.close()
        self.assertEqual(self.arguments.port, [self.port])
        return reached, rows

    def test_fault_boundary_before_dispatch_after_initialized_durability(self):
        reached, _ = self._assert_boundary(
            "before_dispatch", ["initialized", "blocked"], 2, "START_RECONCILED_ABSENT"
        )
        self.assertEqual(reached[0][0], "before_dispatch")

    def test_fault_boundary_after_prepare_before_resume(self):
        reached, _ = self._assert_boundary(
            "after_prepare", ["initialized", "blocked"], 2, "START_POLICY_DENIED"
        )
        self.assertEqual([name for name, _ in reached][:2], ["before_dispatch", "after_prepare"])

    def test_fault_boundary_after_resume_before_active_commit(self):
        reached, _ = self._assert_boundary(
            "after_resume", ["initialized", "blocked"], 2, "START_POLICY_DENIED"
        )
        self.assertEqual(
            [name for name, _ in reached][:3],
            ["before_dispatch", "after_prepare", "after_resume"],
        )

    def test_fault_boundary_after_active_before_response_send(self):
        reached, _ = self._assert_boundary(
            "after_active", ["initialized", "started", "completed"], 0
        )
        names = [name for name, _ in reached]
        self.assertLess(names.index("after_resume"), names.index("after_active"))

    def test_fault_boundary_after_response_send_start_ambiguity(self):
        reached, _ = self._assert_boundary(
            "after_response_send", ["initialized", "started", "completed"], 0
        )
        details = [detail for name, detail in reached if name == "after_response_send"]
        self.assertEqual(details[0]["action"], "start")

    def test_fault_boundary_journal_completion_after_exit_observation(self):
        reached, _ = self._assert_boundary(
            "journal_completion", ["initialized", "started", "completed"], 0
        )
        detail = next(detail for name, detail in reached if name == "journal_completion")
        self.assertEqual(detail, {"action": "status", "classification": "EXITED"})

    def test_fault_boundary_receipt_commit_ambiguity(self):
        reached, rows = self._assert_boundary(
            "receipt_commit", ["initialized", "started", "completed"], 0
        )
        self.assertIsNotNone(rows[-1]["receipt_path"])
        self.assertTrue(Path(rows[-1]["receipt_path"]).is_file())
        self.assertIn("receipt_commit", [name for name, _ in reached])

    def test_fault_boundary_shutdown_close_owner_join_ambiguity(self):
        reached, _ = self._assert_boundary(
            "shutdown", ["initialized", "started", "blocked"], 2,
            "SHUTDOWN_UNVERIFIED_AFTER_CHILD",
        )
        self.assertEqual([name for name, _ in reached].count("shutdown"), 2)


class ReceiptVerificationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name).resolve(strict=True)
        self.directory = self.root / "broker_receipts"
        self.directory.mkdir()
        self.identity = {"pid": 42, "process_start_time": 99, "containment_id": "job:one"}
        timestamp = "2026-01-01T00:00:00.000Z"
        self.body = {
            "format_version": 1, "kind": "obveri.closeout.v1", "lease_id": "lease-x",
            "candidate_digest": "a" * 64, "command_digest": "c" * 64, "fence_generation": 1,
            "resource_identity": dict(self.identity),
            "lifecycle": {"created_at": timestamp, "closed_at": timestamp, "final_state": "CLOSED"},
            "cleanup": {
                "job_termination_requested": True, "evidence_scope": "point_in_time", "job_empty": True,
                "job_active_processes": 0, "job_observed_at": timestamp, "pid_absent": True,
                "pid_snapshot": None, "pid_observed_at": timestamp, "declared_ports_absent": True,
                "declared_ports_snapshot": {}, "ports_observed_at": timestamp,
            },
            "integrity": {"registry_audit_verified": True, "audit_events_digest": "d" * 64, "observations_digest": "e" * 64},
            "preparation_proof": "f" * 64,
        }

    def write(self, body, directory=None):
        raw = _canonical(body, newline=True)
        digest = hashlib.sha256(raw).hexdigest()
        target = directory or self.directory
        target.mkdir(exist_ok=True)
        path = target / f"sha256-{digest}.json"
        path.write_bytes(raw)
        response = {"lease_id": "lease-x", "state": "CLOSED", **self.identity, "candidate_digest": "a" * 64,
                    "cleanup_verified": True, "receipt_digest": digest, "receipt_path": str(path)}
        return response

    def verify(self, response):
        return verify_committed_receipt(response, lease_id="lease-x", candidate="a" * 64,
                                        identity=self.identity, receipts_directory=self.directory)

    def test_exact_receipt_passes_and_forged_shapes_fail(self):
        self.verify(self.write(self.body))
        for mutation in ("extra", "missing", "identity"):
            body = json.loads(json.dumps(self.body))
            if mutation == "extra":
                body["surprise"] = True
            elif mutation == "missing":
                del body["integrity"]["observations_digest"]
            else:
                body["resource_identity"]["pid"] = 43
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.verify(self.write(body))

    def test_path_substitution_is_rejected_even_with_valid_bytes(self):
        other = self.root / "other"
        response = self.write(self.body, other)
        with self.assertRaisesRegex(ValueError, "outside"):
            self.verify(response)


class ShutdownTests(unittest.TestCase):
    def test_bounded_join_preserves_keyboard_interrupt_intent_and_control_flow(self):
        class InterruptThenStopped:
            def __init__(self):
                self.calls = 0
            def join(self, timeout):
                self.calls += 1
                if self.calls == 1:
                    raise KeyboardInterrupt()
            def is_alive(self):
                return self.calls < 2

        intent = [False]
        self.assertTrue(_bounded_join(InterruptThenStopped(), 1, intent))
        self.assertEqual(intent, [True])
        for exceptional in (SystemExit(4), GeneratorExit()):
            thread = mock.Mock()
            thread.join.side_effect = exceptional
            with self.subTest(exception=type(exceptional).__name__), self.assertRaises(type(exceptional)):
                _bounded_join(thread, 1, [False])

    def test_force_process_exit_really_terminates_only_isolated_subprocess(self):
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(ROOT / "src")
        process = subprocess.run(
            [sys.executable, "-c", "from obveri.run_command import force_process_exit; force_process_exit(2); raise RuntimeError('unreachable')"],
            cwd=ROOT, env=environment, capture_output=True, timeout=10,
        )
        self.assertEqual(process.returncode, 2)
        self.assertEqual(process.stdout, b"")
        self.assertEqual(process.stderr, b"")


    def test_shutdown_sets_stop_joins_and_observes_close_result(self):
        stop = threading.Event()
        ready = Queue()
        def owner():
            stop.wait()
            ready.put(("closed", None))
        thread = threading.Thread(target=owner, daemon=True)
        thread.start()
        result = _shutdown(None, stop, thread, ready, join_timeout=1)
        self.assertTrue(result.verified)
        self.assertFalse(thread.is_alive())

    def test_join_timeout_is_unverified_and_force_helper_is_injectable(self):
        release = threading.Event()
        thread = threading.Thread(target=release.wait, daemon=True)
        thread.start()
        try:
            result = _shutdown(None, threading.Event(), thread, Queue(), join_timeout=0.01)
            self.assertFalse(result.joined)
            calls = []
            force_process_exit(exit_function=lambda code: calls.append(code))
            self.assertEqual(calls, [2])
        finally:
            release.set()
            thread.join(1)

    def test_close_failure_after_join_is_unverified(self):
        stop = threading.Event()
        ready = Queue()
        def owner():
            stop.wait()
            ready.put(("closed", RuntimeError("close failed")))
        thread = threading.Thread(target=owner, daemon=True)
        thread.start()
        result = _shutdown(None, stop, thread, ready, join_timeout=1)
        self.assertTrue(result.joined)
        self.assertFalse(result.closed)
        self.assertFalse(result.verified)


@unittest.skipUnless(sys.platform == "win32", "Windows executable admission")
class BinaryAdmissionTests(unittest.TestCase):
    def binary_type(self, value):
        def get_binary_type(_path, output):
            ctypes.cast(output, ctypes.POINTER(ctypes.c_ulong))[0] = value
            return 1
        return get_binary_type

    def test_resolver_rejects_every_unsupported_scs_binary_type(self):
        for binary_type in (1, 2, 3, 4, 5):
            with self.subTest(binary_type=binary_type), \
                 mock.patch.object(ctypes.windll.kernel32, "GetBinaryTypeW", side_effect=self.binary_type(binary_type)), \
                 self.assertRaisesRegex(RunBlocked, "image type is unsupported") as caught:
                _resolve_executable([sys.executable])
            self.assertEqual(caught.exception.code, "EXECUTABLE_UNSUPPORTED")

    def test_resolver_admits_only_approved_native_and_64_bit_types(self):
        canonical = Path(sys.executable).resolve(strict=True)
        for binary_type in (0, 6):
            with self.subTest(binary_type=binary_type), \
                 mock.patch.object(ctypes.windll.kernel32, "GetBinaryTypeW", side_effect=self.binary_type(binary_type)):
                self.assertEqual(_resolve_executable([sys.executable]), canonical)


@unittest.skipUnless(sys.platform == "win32", "native obveri run contract")
class NativeRunTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name).resolve(strict=True)
        self.local = self.root / "local"
        self.storage = self.root / "storage"
        self.runtime = self.root / "runtime"
        for path in (self.local, self.storage, self.runtime):
            path.mkdir()

    def command(self, module: str, code: str, *, child_args=(), ports=(), extra=()):
        command = [sys.executable, "-m", module, "run", "--registry", str(self.storage / "resources.db"),
                   "--runtime-root", str(self.runtime), "--cleanup-observe-seconds", "0"]
        for port in ports:
            command.extend(("--port", str(port)))
        command.extend(extra)
        command.extend(("--", sys.executable, "-c", code, *child_args))
        return command

    def direct_command(self, executable: Path, *child_args: str):
        return [
            sys.executable, "-m", "obveri", "run",
            "--registry", str(self.storage / "resources.db"),
            "--runtime-root", str(self.runtime),
            "--cleanup-observe-seconds", "0",
            "--", str(executable), *child_args,
        ]

    def environment(self):
        environment = os.environ.copy()
        environment["LOCALAPPDATA"] = str(self.local)
        environment["PYTHONPATH"] = str(ROOT / "src")
        return environment

    def rows(self):
        streams = list(self.runtime.glob("*/events.v1.jsonl"))
        self.assertEqual(len(streams), 1)
        return [json.loads(line) for line in streams[0].read_text(encoding="utf-8").splitlines()]

    def rows_for_pid(self, pid: int):
        locator = self.local / f"obveri-run-{pid}.v1.json"
        body = json.loads(locator.read_text(encoding="utf-8"))
        return [json.loads(line) for line in Path(body["result_jsonl"]).read_text(encoding="utf-8").splitlines()]

    def free_port(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def reset(self):
        import shutil
        for path in self.runtime.iterdir():
            shutil.rmtree(path)
        for path in self.local.glob("obveri-run-*.v1.json"):
            path.unlink()
        database = self.storage / "resources.db"
        database.unlink(missing_ok=True)
        for suffix in ("-journal", "-wal", "-shm"):
            Path(str(database) + suffix).unlink(missing_ok=True)

    def test_absent_explicit_runtime_root_is_exclusively_created_after_locator(self):
        self.runtime.rmdir()
        process = subprocess.run(self.command("obveri", "pass"), cwd=ROOT, env=self.environment(),
                                 capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        self.assertTrue(self.runtime.is_dir())
        self.assertEqual([row["event"] for row in self.rows()], ["initialized", "started", "completed"])

    def test_both_entrypoint_modules_preserve_every_mandatory_raw_dword_after_verified_close(self):
        mandatory = (0, 7, 259, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
        for module in ("obveri", "obveri"):
            for raw in mandatory:
                with self.subTest(module=module, raw=raw):
                    process = subprocess.run(self.command(module, f"import ctypes;ctypes.windll.kernel32.ExitProcess({raw})"),
                                             cwd=ROOT, env=self.environment(), capture_output=True, timeout=30)
                    self.assertEqual(process.returncode & 0xFFFFFFFF, raw)
                    self.assertEqual(process.stdout, b"")
                    rows = self.rows()
                    self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
                    self.assertEqual(rows[-1]["child_exit_code"], raw)
                    self.assertTrue(rows[-1]["cleanup_verified"])
                    self.reset()

    def test_attached_stdio_and_literal_child_argv_are_byte_exact_and_framing_is_stderr_only(self):
        stdin_bytes = b"\x00stdin\xff\r\n"
        stdout_bytes = b"OUT\x00\xff\r\n"
        stderr_bytes = b"CHILD-ERR\x00\xfe\r\n"
        code = (
            "import os,sys; data=sys.stdin.buffer.read();"
            "assert data==bytes.fromhex(sys.argv[1]);"
            "assert sys.argv[2:4]==['--child-flag','-x'];"
            "os.write(1,bytes.fromhex(sys.argv[4]));"
            "os.write(2,bytes.fromhex(sys.argv[5]))"
        )
        process = subprocess.run(
            self.command("obveri", code, child_args=(stdin_bytes.hex(), "--child-flag", "-x", stdout_bytes.hex(), stderr_bytes.hex())),
            cwd=ROOT, env=self.environment(), input=stdin_bytes, capture_output=True, timeout=30,
        )
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        self.assertEqual(process.stdout, stdout_bytes)
        self.assertEqual(process.stderr.count(stderr_bytes), 1)
        before, after = process.stderr.split(stderr_bytes)
        self.assertIn(b"OBVERI_EVENT_V1\t", before)
        self.assertIn(b"OBVERI_EVENT_V1\t", after)
        self.assertNotIn(b"OBVERI_EVENT_V1\t", process.stdout)
        self.assertEqual([row["event"] for row in self.rows()], ["initialized", "started", "completed"])

    def test_unrelated_inheritable_handle_is_not_inherited_by_native_child(self):
        kernel = ctypes.windll.kernel32
        kernel.CreateEventW.restype = ctypes.c_void_p
        event = kernel.CreateEventW(None, True, False, None)
        self.assertTrue(event)
        self.addCleanup(kernel.CloseHandle, event)
        os.set_handle_inheritable(event, True)
        code = (
            "import ctypes,sys; kernel=ctypes.windll.kernel32;"
            "ok=kernel.SetEvent(int(sys.argv[1]));"
            "sys.stdout.write('INHERITED' if ok else 'NOT_INHERITED')"
        )
        process = subprocess.run(self.command("obveri", code, child_args=(str(event),)), cwd=ROOT,
                                 env=self.environment(), capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        self.assertEqual(process.stdout, b"NOT_INHERITED")
        self.assertEqual(kernel.WaitForSingleObject(event, 0), 258)  # WAIT_TIMEOUT
        self.assertTrue(os.get_handle_inheritable(event))

    def test_clear_declared_port_succeeds_and_unknown_owner_blocks_without_mutation(self):
        clear = self.free_port()
        success = subprocess.run(self.command("obveri", "pass", ports=(clear,)), cwd=ROOT,
                                 env=self.environment(), capture_output=True, timeout=30)
        self.assertEqual(success.returncode, 0, success.stderr.decode(errors="replace"))
        self.assertEqual(self.rows()[-1]["event"], "completed")
        self.reset()

        marker = self.root / "must-not-exist"
        with socket.socket() as occupied:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            blocked = subprocess.run(
                self.command("obveri", f"from pathlib import Path;Path({str(marker)!r}).write_text('bad')", ports=(port,)),
                cwd=ROOT, env=self.environment(), capture_output=True, timeout=30,
            )
            self.assertEqual(blocked.returncode, 2)
            occupied.getsockname()
        self.assertFalse(marker.exists())
        terminal = self.rows()[-1]
        self.assertEqual(terminal["error"]["code"], "PORT_OWNED_UNKNOWN")
        self.assertIsNone(terminal["pid"])

    def test_concurrent_distinct_runs_share_registry_without_cross_run_evidence(self):
        repositories = []
        for index in range(2):
            repository = self.root / f"repo-{index}"
            repository.mkdir()
            (repository / "tracked.txt").write_text(str(index), encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=repository, check=True)
            subprocess.run(["git", "-c", "user.name=Obveri Test", "-c", "user.email=test@example.invalid",
                            "commit", "-q", "--allow-empty", "-m", "fixture"], cwd=repository, check=True)
            repositories.append(repository)
        commands = [self.command("obveri", "import time;time.sleep(.25)", extra=(
            "--workload-category", "concurrent", "--concurrency-scenario", f"distinct-{index}"))
                    for index in range(2)]
        processes = [subprocess.Popen(command, cwd=repository, env=self.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                     for command, repository in zip(commands, repositories)]
        outputs = [process.communicate(timeout=45) for process in processes]
        run_rows = []
        for process, (stdout, stderr) in zip(processes, outputs):
            self.assertEqual(process.returncode, 0, stderr.decode(errors="replace"))
            self.assertEqual(stdout, b"")
            initialized_line = next(line for line in stderr.splitlines() if line.startswith(b"OBVERI_EVENT_V1\t"))
            initialized = json.loads(initialized_line.split(b"\t", 1)[1])
            rows = self.rows_for_pid(initialized["wrapper_pid"])
            run_rows.append(rows)
            self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
            self.assertEqual(rows[-1]["concurrency_scenario_id"], rows[0]["concurrency_scenario_id"])
        first, second = run_rows
        self.assertNotEqual(first[0]["run_id"], second[0]["run_id"])
        self.assertNotEqual(first[0]["lease_id"], second[0]["lease_id"])
        self.assertNotEqual(first[0]["result_jsonl"], second[0]["result_jsonl"])

    def test_storage_preflight_rejection_matrix_has_exact_code_and_zero_durable_residue(self):
        registry_directory = self.root / "registry-as-directory"
        registry_directory.mkdir()
        runtime_file = self.root / "runtime-as-file"
        runtime_file.write_text("foreign", encoding="utf-8")
        existing_result = self.root / "existing-result.jsonl"
        existing_result.write_text("foreign", encoding="utf-8")
        result_directory = self.root / "result-as-directory.jsonl"
        result_directory.mkdir()
        sidecar_roots = {}
        for suffix in ("-journal", "-wal", "-shm"):
            path = self.storage / ("alias.db" + suffix)
            path.mkdir()
            sidecar_roots[suffix] = path
        nested = self.storage / "nested"
        nested.mkdir()
        cases = (
            ("registry wrong type", ("--registry", str(registry_directory)), "PATH_INVALID"),
            ("runtime wrong type", ("--runtime-root", str(runtime_file)), "PATH_INVALID"),
            ("result collision", ("--result-jsonl", str(existing_result)), "RESULT_COLLISION"),
            ("result wrong type", ("--result-jsonl", str(result_directory)), "PATH_INVALID"),
            ("registry/runtime ancestry", ("--registry", str(nested / "resources.db"), "--runtime-root", str(self.storage)), "PATH_INVALID"),
            *((f"{suffix} sidecar/runtime overlap", ("--registry", str(self.storage / "alias.db"), "--runtime-root", str(path)), "PATH_INVALID")
              for suffix, path in sidecar_roots.items()),
            ("result/runtime overlap", ("--result-jsonl", str(self.runtime / "inside.jsonl")), "PATH_INVALID"),
            ("registry/worktree overlap", ("--registry", str(ROOT / "must-not-create.db")), "PATH_INVALID"),
        )
        for name, replacements, expected in cases:
            with self.subTest(name=name):
                command = self.command("obveri", "pass")
                for option_index in range(0, len(replacements), 2):
                    option, value = replacements[option_index:option_index + 2]
                    if option in command:
                        current = command.index(option)
                        command[current + 1] = value
                    else:
                        boundary = command.index("--")
                        command[boundary:boundary] = [option, value]
                process = subprocess.run(command, cwd=ROOT, env=self.environment(), capture_output=True, timeout=30)
                self.assertEqual(process.returncode, 2)
                diagnostics = [line for line in process.stderr.splitlines() if line.startswith(b"OBVERI_PRECHECK_V1\t")]
                self.assertEqual(len(diagnostics), 1, process.stderr.decode(errors="replace"))
                diagnostic = json.loads(diagnostics[0].split(b"\t", 1)[1])
                self.assertEqual(diagnostic["error"]["code"], expected)
                self.assertEqual(list(self.local.glob("obveri-run-*.v1.json")), [])
                self.assertEqual(list(self.runtime.iterdir()), [])
        self.assertEqual(runtime_file.read_text(encoding="utf-8"), "foreign")
        self.assertEqual(existing_result.read_text(encoding="utf-8"), "foreign")
        self.assertFalse((ROOT / "must-not-create.db").exists())

    def test_conflicting_concurrent_run_is_exactly_normalized_without_starting_second_child(self):
        first = subprocess.Popen(
            self.command("obveri", "import time;time.sleep(5)", extra=(
                "--workload-category", "concurrent", "--concurrency-scenario", "conflict-first")),
            cwd=ROOT, env=self.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            streams = list(self.runtime.glob("*/events.v1.jsonl"))
            if streams and any(len(path.read_text(encoding="utf-8").splitlines()) >= 2 for path in streams):
                break
            time.sleep(0.02)
        else:
            first.kill()
            self.fail("first conflicting run did not reach started")
        marker = self.root / "second-child-ran"
        second = subprocess.run(
            self.command("obveri", f"from pathlib import Path;Path({str(marker)!r}).write_text('bad')", extra=(
                "--workload-category", "concurrent", "--concurrency-scenario", "conflict-second")),
            cwd=ROOT, env=self.environment(), capture_output=True, timeout=30,
        )
        first_stdout, first_stderr = first.communicate(timeout=30)
        self.assertEqual(first.returncode, 0, first_stderr.decode(errors="replace"))
        self.assertEqual(first_stdout, b"")
        self.assertEqual(second.returncode, 2, second.stderr.decode(errors="replace"))
        self.assertFalse(marker.exists())
        streams = list(self.runtime.glob("*/events.v1.jsonl"))
        self.assertEqual(
            len(streams), 2,
            "first stderr:\n" + first_stderr.decode(errors="replace")
            + "\nsecond stderr:\n" + second.stderr.decode(errors="replace"),
        )
        all_rows = [[json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] for path in streams]
        blocked = next(rows for rows in all_rows if rows[-1]["event"] == "blocked")
        completed = next(rows for rows in all_rows if rows[-1]["event"] == "completed")
        self.assertEqual(blocked[-1]["error"]["code"], "START_POLICY_DENIED")
        self.assertIsNone(blocked[-1]["pid"])
        self.assertNotEqual(blocked[0]["run_id"], completed[0]["run_id"])
        self.assertNotEqual(blocked[0]["lease_id"], completed[0]["lease_id"])

    def test_root_exit_with_live_descendant_is_reaped_before_completed(self):
        pid_file = self.root / "descendant.pid"
        code = ("import pathlib,subprocess,sys;"
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))")
        process = subprocess.run(self.command("obveri", code), cwd=ROOT, env=self.environment(), capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        descendant = int(pid_file.read_text())
        from obveri.observer import LocalProcessObserver
        self.assertIsNone(LocalProcessObserver().observe(descendant))
        self.assertTrue(self.rows()[-1]["cleanup_verified"])

    def test_node_spawning_headless_chrome_closes_without_shutdown_uncertainty(self):
        import shutil

        node_text = shutil.which("node.exe") or shutil.which("node")
        browser_candidates = []
        for variable in ("OBVERI_TEST_BROWSER", "CHROME_PATH"):
            configured = os.environ.get(variable)
            if configured:
                browser_candidates.append(Path(configured))
        for executable in ("chrome.exe", "chrome", "msedge.exe", "msedge", "chromium.exe", "chromium"):
            discovered = shutil.which(executable)
            if discovered:
                browser_candidates.append(Path(discovered))
        program_files = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
        program_files_x86 = Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"))
        local_app_data = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local"))
        browser_candidates.extend((
            program_files / "Google" / "Chrome" / "Application" / "chrome.exe",
            program_files_x86 / "Google" / "Chrome" / "Application" / "chrome.exe",
            local_app_data / "Google" / "Chrome" / "Application" / "chrome.exe",
            program_files / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            program_files_x86 / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            local_app_data / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        ))
        browser = next((path for path in browser_candidates if path.is_file()), None)
        if node_text is None or browser is None:
            self.skipTest("Node and a Chromium-family browser are required for the native browser-tree regression")

        script = self.root / "spawn-chrome.js"
        profile = self.root / "chrome-profile"
        script.write_text(
            "const {spawn}=require('node:child_process');"
            "const child=spawn(process.argv[2],["
            "'--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check',"
            "'--user-data-dir='+process.argv[3],'about:blank'"
            "],{detached:false,stdio:'ignore',windowsHide:true});"
            "child.once('error',error=>{console.error(error.stack||String(error));process.exitCode=1});"
            "child.once('spawn',()=>{child.unref();process.stdout.write('chrome-pid='+child.pid+'\\n');"
            "setTimeout(()=>process.exit(process.exitCode||0),250)});",
            encoding="utf-8",
        )
        process = subprocess.run(
            self.direct_command(Path(node_text), str(script), str(browser), str(profile)),
            cwd=ROOT, env=self.environment(), capture_output=True, timeout=45,
        )
        event_files = sorted(self.runtime.glob("*/events.v1.jsonl"))
        diagnostics = {
            str(path.relative_to(self.runtime)): path.read_text(encoding="utf-8", errors="replace")
            for path in event_files
        }
        self.assertEqual(
            process.returncode, 0,
            "stdout=" + process.stdout.decode(errors="replace")
            + "\nstderr=" + process.stderr.decode(errors="replace")
            + "\nevent_files=" + json.dumps(diagnostics, sort_keys=True),
        )
        rows = self.rows()
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
        self.assertTrue(rows[-1]["cleanup_verified"])
        self.assertIsNone(rows[-1]["error"])

    def test_conpty_ctrl_c_reaps_ignoring_descendant_and_releases_port(self):
        from winpty import Backend, PtyProcess
        import winpty.ptyprocess as ptyprocess

        port = self.free_port()
        descendant_pid = self.root / "conpty-descendant.pid"
        descendant_code = (
            "import os,pathlib,signal,socket,sys,time;"
            "signal.signal(signal.SIGINT,signal.SIG_IGN);"
            "listener=socket.socket();"
            "listener.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1);"
            "listener.bind(('127.0.0.1',int(sys.argv[2])));listener.listen();"
            "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));"
            "time.sleep(60)"
        )
        code = (
            "import signal,subprocess,sys,time;"
            "signal.signal(signal.SIGINT,signal.SIG_IGN);"
            "subprocess.Popen(["
            f"sys.executable,'-c',{descendant_code!r},"
            f"{str(descendant_pid)!r},{str(port)!r}]);"
            "time.sleep(60)"
        )
        resolved_backends = []
        native_pty = ptyprocess.PTY

        class CapturingPtyMeta(type):
            def __instancecheck__(cls, instance):
                return isinstance(instance, native_pty)

        class CapturingPty(metaclass=CapturingPtyMeta):
            def __new__(cls, *args, **kwargs):
                backend = args[2] if len(args) >= 3 else kwargs["backend"]
                resolved_backends.append(backend)
                return native_pty(*args, **kwargs)

        process = None
        descendant = None
        output = ""
        completed = False
        try:
            with (
                mock.patch.dict(os.environ, {"PYWINPTY_BACKEND": "0"}),
                mock.patch.object(ptyprocess, "PTY", CapturingPty),
            ):
                process = PtyProcess.spawn(
                    self.command("obveri", code, ports=(port,)),
                    cwd=str(ROOT), env=self.environment(), backend=Backend.ConPTY,
                )
            self.assertEqual(resolved_backends, [Backend.ConPTY])
            deadline = time.monotonic() + 20
            while True:
                streams = list(self.runtime.glob("*/events.v1.jsonl"))
                started = bool(
                    streams
                    and len(streams[0].read_text(encoding="utf-8").splitlines()) >= 2
                )
                if descendant_pid.exists():
                    try:
                        descendant = int(descendant_pid.read_text(encoding="utf-8"))
                    except ValueError:
                        descendant = None
                if started and descendant is not None:
                    break
                if not process.pty.isalive():
                    self.fail(f"ConPTY wrapper exited before readiness: {process.exitstatus}")
                if time.monotonic() > deadline:
                    self.fail("ConPTY workload did not reach started state with a live descendant")
                time.sleep(0.05)

            process.write("\x03")
            deadline = time.monotonic() + 30
            while process.pty.isalive():
                if time.monotonic() > deadline:
                    self.fail("ConPTY Ctrl+C did not terminate the wrapper within 30 seconds")
                time.sleep(0.05)
            exit_status = process.exitstatus
            while True:
                try:
                    output += process.read(65536)
                except EOFError:
                    break
            completed = True
        finally:
            if process is not None:
                try:
                    if not completed and process.pty.isalive():
                        try:
                            subprocess.run(
                                ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                                capture_output=True, check=False, timeout=10,
                            )
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                finally:
                    try:
                        process.close(force=True)
                    finally:
                        if descendant is None and descendant_pid.exists():
                            try:
                                descendant = int(descendant_pid.read_text(encoding="utf-8"))
                            except ValueError:
                                descendant = None
                        if descendant is not None:
                            deadline = time.monotonic() + 5
                            while LocalProcessObserver().observe(descendant) is not None:
                                if time.monotonic() > deadline:
                                    try:
                                        subprocess.run(
                                            ["taskkill.exe", "/PID", str(descendant), "/T", "/F"],
                                            capture_output=True, check=False, timeout=10,
                                        )
                                    except (OSError, subprocess.TimeoutExpired):
                                        pass
                                    break
                                time.sleep(0.05)
                            deadline = time.monotonic() + 5
                            while LocalProcessObserver().observe(descendant) is not None:
                                if time.monotonic() > deadline:
                                    self.fail("emergency cleanup could not terminate ConPTY fixture")
                                time.sleep(0.05)

        self.assertEqual(exit_status, 130, output)
        self.assertNotIn("Traceback (most recent call last)", output)
        self.assertNotIn("KeyboardInterrupt", output)
        self.assertNotIn("AssertionError", output)
        rows = self.rows()
        self.assertEqual([row["event"] for row in rows], ["initialized", "started", "completed"])
        terminal = rows[-1]
        self.assertEqual((terminal["outcome"], terminal["termination_reason"]), ("interrupted", "user_interrupt"))
        self.assertTrue(terminal["cleanup_verified"])
        self.assertIsNone(terminal["error"])
        descendant = int(descendant_pid.read_text(encoding="utf-8"))
        self.assertIsNone(LocalProcessObserver().observe(descendant))
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            probe.bind(("127.0.0.1", port))

    def test_ctrl_c_child_handler_and_ignorer_both_finish_verified(self):
        for index, behavior in enumerate(("signal.SIG_IGN", "lambda *args: None")):
            with self.subTest(behavior=behavior):
                ready = self.root / f"signal-handler-ready-{index}"
                code = (
                    "import pathlib,signal,time;"
                    f"signal.signal(signal.SIGINT,{behavior});"
                    f"pathlib.Path({str(ready)!r}).write_text('ready');"
                    "time.sleep(60)"
                )
                process = subprocess.Popen(self.command("obveri", code), cwd=ROOT, env=self.environment(),
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
                try:
                    import time
                    deadline = time.monotonic() + 15
                    while True:
                        streams = list(self.runtime.glob("*/events.v1.jsonl"))
                        if streams and len(streams[0].read_text(encoding="utf-8").splitlines()) >= 2 and ready.exists():
                            break
                        if time.monotonic() > deadline:
                            self.fail("run did not start with the child signal handler ready")
                        time.sleep(0.05)
                    os.kill(process.pid, signal.CTRL_C_EVENT)
                    stdout, stderr = process.communicate(timeout=30)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate(timeout=10)
                try:
                    diagnostic = stderr.decode(errors="replace")
                    self.assertEqual(process.returncode, 130, diagnostic)
                    self.assertEqual(stdout, b"")
                    self.assertNotIn("Traceback (most recent call last)", diagnostic)
                    self.assertNotIn("KeyboardInterrupt", diagnostic)
                    self.assertNotIn("AssertionError", diagnostic)
                    rows = self.rows()
                    self.assertEqual(
                        [row["event"] for row in rows],
                        ["initialized", "started", "completed"],
                    )
                    terminal = rows[-1]
                    self.assertEqual(
                        (terminal["outcome"], terminal["termination_reason"]),
                        ("interrupted", "user_interrupt"),
                    )
                    self.assertTrue(terminal["cleanup_verified"])
                    self.assertIsNone(terminal["error"])
                finally:
                    self.reset()


if __name__ == "__main__":
    unittest.main()
