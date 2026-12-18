from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
SPEC = importlib.util.spec_from_file_location("evaluate_run_dogfood", ROOT / "scripts" / "evaluate_run_dogfood.py")
assert SPEC and SPEC.loader
EVALUATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVALUATOR)


def canonical(value, newline=False):
    return EVALUATOR.canonical(value, newline)


def stamp(day: int, minute: int = 0) -> str:
    value = datetime(2026, 11, day, 9, minute, tzinfo=timezone.utc)
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def stamp_ms(day: int, minute: int, elapsed_ms: float) -> str:
    value = datetime(2026, 11, day, 9, minute, tzinfo=timezone.utc) + timedelta(milliseconds=elapsed_ms)
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


class DogfoodEvaluatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(strict=True)
        self.locator_root = self.root / "operator-locators"
        self.campaign_id = "v7-dogfood"
        (self.locator_root / self.campaign_id).mkdir(parents=True)
        self.manifest = self.build_fixture()

    def write_json(self, path: Path, value, newline=True):
        path.write_bytes(canonical(value, newline))

    def event_base(self, index: int, category: str, template_id: str | None, scenario: str | None, paths: dict[str, Path], day: int):
        return {
            "schema_version": 1, "event": None, "wrapper_pid": 1000 + index,
            "run_id": f"run-{index}", "locator_path": str(paths["locator"]), "result_jsonl": str(paths["jsonl"]),
            "invoked_at": stamp(day), "invoked_timezone_offset_minutes": 0, "occurred_at": stamp(day),
            "active_at": None, "start_evidence_source": None, "start_latency_ms": None,
            "cleanup_observation_anchor_at": None, "stage": None, "outcome": None, "termination_reason": None,
            "lease_id": f"lease-{index}", "pid": None, "process_start_time": None, "containment_id": None,
            "candidate_digest": None, "resolved_executable": None,
            "child_exit_code": None, "final_state": None, "cleanup_verified": None, "receipt_path": None,
            "receipt_digest": None, "repository_id": "sha256:" + ("a" * 64 if index % 2 == 0 else "b" * 64),
            "client_id": "hermes" if index % 2 == 0 else "codex", "template_id": template_id,
            "workload_category": category, "concurrency_scenario_id": scenario,
            "cleanup_observation_schedule_seconds": [0, 2, 30], "cleanup_observations": None, "error": None,
        }

    def output_for(self, template_id: str | None):
        if template_id == "T01": return b"obveri-smoke\r\n", b""
        if template_id == "T04": return b"dogfood-input\r\n", b""
        if template_id == "T05": return b"out\r\n", b"err\r\n"
        if template_id == "T07": return b"", b"Ran 3 tests\r\nOK\r\n"
        if template_id == "T12": return b"obveri-node\r\n", b""
        return b"", b""

    def build_fixture(self, extra: int = 0) -> Path:
        tools = self.root / "tools"
        tools.mkdir(exist_ok=True)
        executables = {}
        for name in EVALUATOR.EXECUTABLE_KEYS:
            path = tools / name
            path.write_bytes(b"MZ-test-fixture")
            executables[name] = str(path.resolve())
        assignments = []
        for template_id in EVALUATOR.TEMPLATES:
            assignments.extend([(EVALUATOR.TEMPLATES[template_id]["category"], template_id, None, slot) for slot in (1, 2)])
        assignments.append(("nonzero", None, None, None))
        assignments.extend(("server", None, None, None) for _ in range(10))
        assignments.extend(("interrupt", None, None, None) for _ in range(5))
        # Ten overlapping concurrent runs in five scenarios.
        assignments.extend(("concurrent", None, f"scenario-{i // 2}", None) for i in range(10))
        assignments.extend(("short", None, None, None) for _ in range(extra))
        self.assertEqual(len(assignments), 50 + extra)
        records = []
        for index, (category, template_id, scenario, slot) in enumerate(assignments):
            directory = self.root / f"run-{index}"
            directory.mkdir()
            paths = {name: directory / filename for name, filename in {
                "jsonl": "events.jsonl", "stdout": "stdout.bin",
                "stderr": "stderr.bin", "stdin": "stdin.bin",
            }.items()}
            paths["locator"] = self.locator_root / self.campaign_id / f"obveri-run-{1000 + index}.v1.json"
            day = 1 + index // 10
            initialized = self.event_base(index, category, template_id, scenario, paths, day)
            initialized.update(event="initialized", stage="initialization", outcome="initializing")
            started = dict(initialized)
            started.update(event="started", occurred_at=stamp(day, 1), active_at=stamp(day, 1),
                           start_evidence_source="direct", start_latency_ms=100.0, stage="start", outcome="running",
                           pid=2000 + index, process_start_time=index, containment_id=f"job:{index}",
                           candidate_digest="c" * 64,
                           resolved_executable=executables[(EVALUATOR.TEMPLATES[template_id]["exe"] if template_id else "python.exe")])
            spec = EVALUATOR.TEMPLATES.get(template_id)
            command = [executables[spec["exe"]], *spec["args"]] if spec else [executables["python.exe"], "-c", "pass"]
            command_cwd = str(self.root.resolve())
            identity = {"pid": 2000 + index, "process_start_time": index, "containment_id": f"job:{index}"}
            receipt = {
                "format_version": 1, "kind": "obveri.closeout.v1", "lease_id": started["lease_id"],
                "candidate_digest": "c" * 64, "command_digest": EVALUATOR.command_digest(command, command_cwd), "fence_generation": 1,
                "resource_identity": identity,
                "lifecycle": {"created_at": stamp(day), "closed_at": stamp(day, 2), "final_state": "CLOSED"},
                "cleanup": {"job_termination_requested": True, "evidence_scope": "point_in_time", "job_empty": True,
                            "job_active_processes": 0, "job_observed_at": stamp(day, 2), "pid_absent": True,
                            "pid_snapshot": None, "pid_observed_at": stamp(day, 2), "declared_ports_absent": True,
                            "declared_ports_snapshot": {}, "ports_observed_at": stamp(day, 2)},
                "integrity": {"registry_audit_verified": True, "audit_events_digest": "e" * 64, "observations_digest": "f" * 64},
                "preparation_proof": "1" * 64,
            }
            receipt_raw = canonical(receipt, True)
            receipt_digest = hashlib.sha256(receipt_raw).hexdigest()
            receipt_path = directory / f"sha256-{receipt_digest}.json"
            receipt_path.write_bytes(receipt_raw)
            terminal = dict(started)
            raw_exit = EVALUATOR.TEMPLATES[template_id]["exit"] if template_id else (7 if category == "nonzero" else 0)
            interrupted = category == "interrupt"
            observations = [
                {"offset_seconds": offset, "elapsed_ms": float(offset * 1000 + 100), "observed_at": stamp(day, 2),
                 "pid_absent": True, "declared_ports_bindable": True} for offset in (0, 2, 30)
            ]
            elapsed_ms = 60000.0 if category == "server" else (2000.0 if template_id == "T06" else 1000.0)
            terminal.update(event="completed", occurred_at=stamp_ms(day, 1, elapsed_ms), stage="shutdown",
                            outcome="interrupted" if interrupted else "child_exited",
                            termination_reason="user_interrupt" if interrupted else "natural_exit",
                            child_exit_code=None if interrupted else raw_exit, final_state="CLOSED", cleanup_verified=True,
                            cleanup_observation_anchor_at=stamp(day, 2), cleanup_observations=observations,
                            receipt_path=str(receipt_path), receipt_digest=receipt_digest, error=None)
            paths["jsonl"].write_bytes(b"".join(canonical(event, True) for event in (initialized, started, terminal)))
            locator = {
                "schema_version": 1, "record_type": "obveri_run_locator", "wrapper_pid": 1000 + index,
                "run_id": f"run-{index}", "lease_id": f"lease-{index}", "phase": "terminal",
                "invoked_at": stamp(day), "updated_at": stamp(day, 2), "locator_path": str(paths["locator"]),
                "intended_run_directory": str(directory), "intended_result_jsonl": str(paths["jsonl"]),
                "result_jsonl": str(paths["jsonl"]), "evidence_path": str(paths["jsonl"]),
                "receipt_path": str(receipt_path), "terminal_event": "completed", "error": None,
            }
            self.write_json(paths["locator"], locator)
            stdout, child_stderr = self.output_for(template_id)
            paths["stdout"].write_bytes(stdout)
            paths["stderr"].write_bytes(canonical_frame(initialized) + child_stderr + canonical_frame(terminal))
            stdin = EVALUATOR.TEMPLATES[template_id]["stdin"] if template_id else b""
            paths["stdin"].write_bytes(stdin)
            records.append({
                "record_id": f"run-{index}", "locator_path": str(paths["locator"]), "jsonl_path": str(paths["jsonl"]),
                "stdout_path": str(paths["stdout"]), "stderr_path": str(paths["stderr"]), "stdin_path": str(paths["stdin"]),
                "command_argv": command, "command_cwd": command_cwd, "resource_identity": identity,
                "expected_child_exit_code": raw_exit if category == "nonzero" else None,
                "wrapper_exit_dword": 130 if interrupted else raw_exit,
                "elapsed_ms": elapsed_ms, "scored_execution": slot,
                "real_ctrl_c_delivered": interrupted, "manual_broker_operation": False,
                "review": {"criteria": [True] * 5, "next_action": "none"},
            })
        manifest = {
            "schema_version": 1, "cohort_id": "v7-dogfood", "frozen_before_day1": True,
            "obveri_repository_id": "sha256:" + "a" * 64, "canonical_executables": executables,
            "initialized_record_ids": [record["record_id"] for record in records],
            "records": records, "preflight_diagnostics": 0, "initialization_blocked": 0,
            "open_high_critical_defects": 0,
        }
        path = self.root / "manifest.json"
        self.write_json(path, manifest)
        return path

    def evaluate(self):
        return EVALUATOR.evaluate(self.manifest, self.locator_root, self.campaign_id)

    def load_manifest(self):
        return json.loads(self.manifest.read_text(encoding="utf-8"))

    def save_manifest(self, value):
        self.write_json(self.manifest, value)

    def events_for(self, record):
        path = Path(record["jsonl_path"])
        return path, [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def save_events(self, record, events, *, sync_stderr=True):
        Path(record["jsonl_path"]).write_bytes(b"".join(canonical(event, True) for event in events))
        if sync_stderr:
            stderr_path = Path(record["stderr_path"])
            residual = b"".join(
                line for line in stderr_path.read_bytes().splitlines(keepends=True)
                if not line.startswith(b"OBVERI_EVENT_V1")
            )
            stderr_path.write_bytes(canonical_frame(events[0]) + residual + canonical_frame(events[-1]))

    def assert_cli_invalid(self, message_pattern: str):
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = EVALUATOR.main([
                str(self.manifest), "--locator-root", str(self.locator_root),
                "--campaign-id", self.campaign_id,
            ])
        self.assertEqual(exit_code, 2)
        verdict = json.loads(output.getvalue())
        self.assertEqual(verdict["decision"], "INVALID")
        self.assertRegex(verdict["error"], message_pattern)

    def make_post_cleanup_failure(self, record, *, observations=None):
        _, events = self.events_for(record)
        terminal = events[-1]
        error = {"code": "POST_CLEANUP_OBSERVATION_FAILED", "message": "observation failed",
                 "remediation_key": "preserve_and_escalate_evidence", "next_action": "escalate_evidence"}
        terminal.update(event="blocked", stage="shutdown", outcome="evidence_blocked",
                        termination_reason="post_cleanup_observation_failed", child_exit_code=None,
                        cleanup_verified=False, final_state="CLOSED", cleanup_observations=[] if observations is None else observations,
                        error=error)
        self.save_events(record, events)
        locator = json.loads(Path(record["locator_path"]).read_text(encoding="utf-8"))
        locator.update(terminal_event="blocked", error=error)
        self.write_json(Path(record["locator_path"]), locator)
        record["review"]["next_action"] = "escalate_evidence"

    def rewrite_receipt(self, record, mutate):
        _, events = self.events_for(record)
        terminal = events[-1]
        old = Path(terminal["receipt_path"])
        body = json.loads(old.read_text(encoding="utf-8"))
        mutate(body)
        raw = canonical(body, True)
        digest = hashlib.sha256(raw).hexdigest()
        new = old.parent / f"sha256-{digest}.json"
        new.write_bytes(raw)
        terminal["receipt_path"] = str(new)
        terminal["receipt_digest"] = digest
        self.save_events(record, events)
        locator = json.loads(Path(record["locator_path"]).read_text(encoding="utf-8"))
        locator["receipt_path"] = str(new)
        self.write_json(Path(record["locator_path"]), locator)

    def test_passing_frozen_cohort_has_objective_go_metrics(self):
        result = self.evaluate()
        self.assertEqual(result["decision"], "GO")
        self.assertEqual(result["metrics"]["initialized_denominator"], 50)
        self.assertEqual(result["metrics"]["started_denominator"], 50)
        self.assertEqual(result["metrics"]["template_passing"], 12)
        self.assertEqual(result["metrics"]["p95_start_latency_ms"], 100.0)
        self.assertEqual(result["metrics"]["active_local_days"], 5)

    def test_wrong_template_count_fails_closed(self):
        body = self.load_manifest(); body["records"][1]["scored_execution"] = 1; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "exactly two"):
            self.evaluate()

    def test_denominator_exclusion_fails_closed(self):
        body = self.load_manifest(); body["records"].pop(); self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "independent locator inventory"):
            self.evaluate()

    def test_more_than_50_initialized_runs_are_accepted_without_exclusion(self):
        extra_temp = tempfile.TemporaryDirectory()
        self.addCleanup(extra_temp.cleanup)
        self.root = Path(extra_temp.name).resolve(strict=True)
        self.locator_root = self.root / "operator-locators"
        (self.locator_root / self.campaign_id).mkdir(parents=True)
        self.manifest = self.build_fixture(extra=2)
        result = self.evaluate()
        self.assertEqual(result["decision"], "GO")
        self.assertEqual(result["metrics"]["initialized_denominator"], 52)

    def test_attempted_exclusion_from_inventory_is_invalid(self):
        body = self.load_manifest(); body["initialized_record_ids"].pop(); self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "inventory"):
            self.evaluate()

    def test_deleting_record_and_inventory_entry_cannot_hide_discovered_locator(self):
        body = self.load_manifest()
        removed = body["records"].pop()
        body["initialized_record_ids"].remove(removed["record_id"])
        self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "independent locator inventory"):
            self.evaluate()

    def test_extra_locator_is_invalid(self):
        body = self.load_manifest()
        source = json.loads(Path(body["records"][0]["locator_path"]).read_text(encoding="utf-8"))
        target = self.locator_root / self.campaign_id / "obveri-run-999999.v1.json"
        source.update(wrapper_pid=999999, run_id="run-extra", lease_id="lease-extra", locator_path=str(target))
        self.write_json(target, source)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "independent locator inventory"):
            self.evaluate()

    def test_missing_locator_is_invalid(self):
        body = self.load_manifest()
        Path(body["records"][0]["locator_path"]).unlink()
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "independent locator inventory"):
            self.evaluate()

    def test_malformed_locator_in_selected_campaign_is_invalid(self):
        body = self.load_manifest()
        Path(body["records"][0]["locator_path"]).write_bytes(b"not-json")
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "locator"):
            self.evaluate()

    def test_cross_campaign_locator_is_not_in_selected_frozen_campaign(self):
        other = self.locator_root / "other-campaign"
        other.mkdir()
        (other / "obveri-run-1.v1.json").write_bytes(b"not-json")
        self.assertEqual(self.evaluate()["decision"], "GO")
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "campaign"):
            EVALUATOR.evaluate(self.manifest, self.locator_root, "other-campaign")

    def test_stale_or_missing_terminal_fails_closed(self):
        body = self.load_manifest(); path = Path(body["records"][0]["jsonl_path"])
        path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "cardinality/order"):
            self.evaluate()

    def test_invalid_frame_delimiter_is_invalid_wrapper_framing(self):
        body = self.load_manifest(); record = next(item for item in body["records"] if item["command_argv"][1:] == ["diff", "--check"])
        Path(record["stderr_path"]).write_bytes(b"OBVERI_EVENT_V1 " + Path(record["stderr_path"]).read_bytes())
        self.assert_cli_invalid("stderr.*fram|wrapper.*fram")

    def test_all_event_wrapper_pids_cannot_diverge_from_discovered_locator(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        for event in events:
            event["wrapper_pid"] += 50000
        self.save_events(record, events)
        self.assert_cli_invalid("wrapper PID|locator filename")

    def test_terminal_active_at_must_preserve_started_state(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        events[-1]["active_at"] = stamp(1, 2)
        self.save_events(record, events)
        self.assert_cli_invalid("active_at|started state")

    def test_terminal_start_evidence_source_must_preserve_started_state(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        events[-1]["start_evidence_source"] = "reconciled"
        self.save_events(record, events)
        self.assert_cli_invalid("start_evidence_source|started state")

    def test_terminal_start_latency_must_preserve_started_state(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        events[-1]["start_latency_ms"] = 101.0
        self.save_events(record, events)
        self.assert_cli_invalid("start_latency_ms|started state")

    def test_started_state_types_remain_strict_even_when_terminal_matches(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        events[1]["start_latency_ms"] = True
        events[-1]["start_latency_ms"] = True
        self.save_events(record, events)
        self.assert_cli_invalid("start_latency_ms|schema")

    def test_nonfinite_started_state_is_invalid_even_when_terminal_matches(self):
        body = self.load_manifest(); record = body["records"][0]
        path, events = self.events_for(record)
        events[1]["start_latency_ms"] = float("nan")
        events[-1]["start_latency_ms"] = float("nan")
        path.write_bytes("".join(
            json.dumps(event, allow_nan=True, sort_keys=True, separators=(",", ":")) + "\n"
            for event in events
        ).encode("utf-8"))
        self.assert_cli_invalid("nonfinite|unsupported|range")

    def test_raw_stderr_rejects_missing_duplicate_extra_and_mismatched_frames(self):
        body = self.load_manifest(); record = body["records"][0]
        stderr_path = Path(record["stderr_path"])
        original = stderr_path.read_bytes()
        _, events = self.events_for(record)
        cases = {
            "missing": canonical_frame(events[0]),
            "duplicate": original + canonical_frame(events[-1]),
            "extra-started": canonical_frame(events[0]) + canonical_frame(events[1]) + canonical_frame(events[-1]),
            "mismatched": canonical_frame(events[0]) + canonical_frame(events[0]),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                stderr_path.write_bytes(raw)
                self.assert_cli_invalid("stderr.*fram|wrapper.*fram")
        stderr_path.write_bytes(original)

    def test_reviewer_natural_run_relabel_without_raw_stderr_continuity_is_invalid(self):
        body = self.load_manifest()
        record = next(item for item in body["records"] if item["real_ctrl_c_delivered"])
        _, events = self.events_for(record)
        for event in events:
            event["workload_category"] = "short"
        events[-1].update(outcome="child_exited", termination_reason="natural_exit", child_exit_code=0)
        record["wrapper_exit_dword"] = 0
        record["real_ctrl_c_delivered"] = False
        self.save_events(record, events, sync_stderr=False)
        self.save_manifest(body)
        self.assert_cli_invalid("stderr.*fram|wrapper.*fram")

    def test_metric_manipulation_is_rejected(self):
        body = self.load_manifest(); path = Path(body["records"][0]["jsonl_path"])
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        events[1]["start_latency_ms"] = -1
        path.write_bytes(b"".join(canonical(event, True) for event in events))
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "schema failed"):
            self.evaluate()

    def test_one_post_cleanup_failure_is_no_go_even_above_95_percent(self):
        body = self.load_manifest()
        self.make_post_cleanup_failure(body["records"][-1])
        self.save_manifest(body)
        result = self.evaluate()
        self.assertEqual(result["metrics"]["verified_cleanup_rate"], 49 / 50)
        self.assertTrue(result["gates"]["verified_cleanup_at_least_95_percent"])
        self.assertFalse(result["gates"]["zero_orphan_or_port_failures"])
        self.assertEqual(result["decision"], "NO_GO")

    def test_false_observation_fails_zero_orphan_gate(self):
        body = self.load_manifest()
        observations = [{"offset_seconds": offset, "elapsed_ms": float(offset * 1000 + 100), "observed_at": stamp(5, 2),
                         "pid_absent": offset != 2, "declared_ports_bindable": True} for offset in (0, 2, 30)]
        self.make_post_cleanup_failure(body["records"][-1], observations=observations)
        self.save_manifest(body)
        self.assertFalse(self.evaluate()["gates"]["zero_orphan_or_port_failures"])

    def test_late_observation_fails_zero_orphan_gate(self):
        body = self.load_manifest()
        observations = [{"offset_seconds": offset, "elapsed_ms": float(offset * 1000 + 100), "observed_at": stamp(5, 2),
                         "pid_absent": True, "declared_ports_bindable": True} for offset in (0, 2, 30)]
        observations[-1]["elapsed_ms"] = 31001.0
        self.make_post_cleanup_failure(body["records"][-1], observations=observations)
        self.save_manifest(body)
        self.assertFalse(self.evaluate()["gates"]["zero_orphan_or_port_failures"])

    def test_short_server_is_invalid(self):
        body = self.load_manifest(); record = next(item for item in body["records"] if item["elapsed_ms"] == 60000.0)
        record["elapsed_ms"] = 59999.0; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "at least 60000|elapsed"):
            self.evaluate()

    def test_server_duration_is_derived_from_authoritative_event_clocks(self):
        body = self.load_manifest()
        record = next(item for item in body["records"] if item["elapsed_ms"] == 60000.0)
        _, events = self.events_for(record)
        events[-1]["occurred_at"] = events[1]["active_at"]
        self.save_events(record, events)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "server.*60000|elapsed"):
            self.evaluate()

    def test_elapsed_manifest_must_equal_authoritative_clock_interval(self):
        body = self.load_manifest()
        body["records"][0]["elapsed_ms"] = 999.0
        self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "elapsed"):
            self.evaluate()

    def test_nonfinite_elapsed_is_invalid(self):
        body = self.load_manifest()
        body["records"][0]["elapsed_ms"] = float("nan")
        self.manifest.write_text(json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "nonfinite"):
            self.evaluate()

    def test_reversed_authoritative_clocks_are_invalid(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        events[-1]["occurred_at"] = stamp(1, 0)
        self.save_events(record, events)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "precedes|clock"):
            self.evaluate()

    def test_malformed_authoritative_clock_is_invalid(self):
        body = self.load_manifest(); record = body["records"][0]
        _, events = self.events_for(record)
        events[1]["active_at"] = "not-a-clock"
        self.save_events(record, events)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "schema|timestamp|clock"):
            self.evaluate()

    def test_duplicate_record_is_structurally_invalid(self):
        body = self.load_manifest(); body["records"][1]["record_id"] = body["records"][0]["record_id"]; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "unique"):
            self.evaluate()

    def test_unspecified_nonzero_expectation_is_invalid(self):
        body = self.load_manifest(); record = next(item for item in body["records"] if item["expected_child_exit_code"] is not None)
        record["expected_child_exit_code"] = None; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "freeze a nonzero"):
            self.evaluate()

    def test_zero_and_nonmatching_nonzero_expectations_are_invalid(self):
        body = self.load_manifest(); record = next(item for item in body["records"] if item["expected_child_exit_code"] is not None)
        record["expected_child_exit_code"] = 0; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "freeze a nonzero"):
            self.evaluate()

    def test_nonmatching_nonzero_expectation_is_invalid(self):
        body = self.load_manifest(); record = next(item for item in body["records"] if item["expected_child_exit_code"] is not None and item["scored_execution"] is None)
        record["expected_child_exit_code"] += 1; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "does not match"):
            self.evaluate()

    def test_frozen_template_nonzero_expectation_cannot_be_relabelled(self):
        body = self.load_manifest()
        record = next(item for item in body["records"] if item["scored_execution"] == 1 and item["expected_child_exit_code"] == 7)
        record["expected_child_exit_code"] = 999
        self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "frozen template.*exit|expectation"):
            self.evaluate()

    def test_all_interrupt_wrapper_exits_must_be_130(self):
        body = self.load_manifest()
        for record in body["records"]:
            if record["real_ctrl_c_delivered"]:
                record["wrapper_exit_dword"] = 0
        self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "interrupt.*130"):
            self.evaluate()

    def test_template_scoring_11_is_go_and_10_is_no_go(self):
        body = self.load_manifest()
        t01 = next(record for record in body["records"] if record["command_argv"][1:] == ["-c", "print('obveri-smoke')"])
        Path(t01["stdout_path"]).write_bytes(b"wrong\n")
        eleven = self.evaluate()
        self.assertEqual((eleven["decision"], eleven["metrics"]["template_passing"]), ("GO", 11))
        t04 = next(record for record in body["records"] if "sys.stdin.readline" in " ".join(record["command_argv"]))
        Path(t04["stdout_path"]).write_bytes(b"wrong\n")
        ten = self.evaluate()
        self.assertEqual((ten["decision"], ten["metrics"]["template_passing"]), ("NO_GO", 10))
        self.assertEqual(list(ten["metrics"]["failed_templates"]), ["T01", "T04"])

    def test_relabelled_command_is_invalid(self):
        body = self.load_manifest(); body["records"][0]["command_argv"][-1] = "print('relabeled')"; self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "command digest"):
            self.evaluate()

    def test_cwd_mismatch_is_invalid(self):
        body = self.load_manifest(); record = body["records"][0]
        record["command_cwd"] = str(Path(record["locator_path"]).parent.resolve()); self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "command digest"):
            self.evaluate()

    def test_resolved_executable_mismatch_is_invalid(self):
        body = self.load_manifest(); record = body["records"][0]; _, events = self.events_for(record)
        events[1]["resolved_executable"] = body["canonical_executables"]["git.exe"]
        events[2]["resolved_executable"] = body["canonical_executables"]["git.exe"]
        self.save_events(record, events)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "resolved executable"):
            self.evaluate()

    def test_started_candidate_mutation_only_is_explicitly_invalid(self):
        body = self.load_manifest(); record = body["records"][0]; _, events = self.events_for(record)
        events[1]["candidate_digest"] = "d" * 64
        self.save_events(record, events)
        self.assert_cli_invalid("candidate")

    def test_terminal_identity_mutation_only_is_explicitly_invalid(self):
        body = self.load_manifest(); record = body["records"][0]; _, events = self.events_for(record)
        events[-1]["pid"] += 1
        self.save_events(record, events)
        self.assert_cli_invalid("terminal.*identity|identity.*started")

    def test_terminal_resolved_executable_mutation_only_is_explicitly_invalid(self):
        body = self.load_manifest(); record = body["records"][0]; _, events = self.events_for(record)
        events[-1]["resolved_executable"] = body["canonical_executables"]["git.exe"]
        self.save_events(record, events)
        self.assert_cli_invalid("resolved executable|terminal.*started")

    def test_redirecting_all_event_declared_paths_is_explicitly_invalid(self):
        body = self.load_manifest(); record = body["records"][0]; other = body["records"][1]
        _, events = self.events_for(record)
        for event in events:
            event["locator_path"] = other["locator_path"]
            event["result_jsonl"] = other["jsonl_path"]
        self.save_events(record, events)
        self.assert_cli_invalid("event.*path|locator path|result.*path")

    def test_locator_receipt_from_another_run_is_explicitly_invalid(self):
        body = self.load_manifest(); record = body["records"][0]; other = body["records"][1]
        _, other_events = self.events_for(other)
        locator_path = Path(record["locator_path"])
        locator = json.loads(locator_path.read_text(encoding="utf-8"))
        locator["receipt_path"] = other_events[-1]["receipt_path"]
        self.write_json(locator_path, locator)
        self.assert_cli_invalid("locator.*receipt|receipt.*locator")

    def test_duplicate_run_id_across_initialized_and_blocked_is_explicitly_invalid(self):
        body = self.load_manifest(); source_path = Path(body["records"][0]["locator_path"])
        blocked_path = self.locator_root / self.campaign_id / "obveri-run-999999.v1.json"
        blocked = json.loads(source_path.read_text(encoding="utf-8"))
        blocked.update(
            wrapper_pid=999999, phase="initialization_blocked", locator_path=str(blocked_path),
            result_jsonl=None, evidence_path=str(blocked_path), receipt_path=None,
            terminal_event="initialization_blocked",
            error={"code": "INITIALIZATION_BLOCKED", "message": "run initialization failed; preserve authoritative evidence",
                   "remediation_key": "preserve_and_escalate_evidence", "next_action": "escalate_evidence"},
        )
        self.write_json(blocked_path, blocked)
        body["initialization_blocked"] = 1
        self.save_manifest(body)
        self.assert_cli_invalid("duplicate.*run ID")

    def test_receipt_command_digest_is_invalid(self):
        body = self.load_manifest(); self.rewrite_receipt(body["records"][0], lambda value: value.__setitem__("command_digest", "0" * 64))
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "command digest"):
            self.evaluate()

    def test_receipt_full_shape_is_validated_by_shared_verifier(self):
        body = self.load_manifest(); self.rewrite_receipt(body["records"][0], lambda value: value["integrity"].pop("observations_digest"))
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "schema|integrity"):
            self.evaluate()

    def test_receipt_identity_mismatch_is_invalid(self):
        body = self.load_manifest(); self.rewrite_receipt(body["records"][0], lambda value: value["resource_identity"].__setitem__("pid", 9999))
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "identity"):
            self.evaluate()

    def test_receipt_and_manifest_identity_cannot_override_started_authority(self):
        body = self.load_manifest(); record = body["records"][0]
        record["resource_identity"]["process_start_time"] = 987654
        record["resource_identity"]["containment_id"] = "job:forged"
        self.rewrite_receipt(record, lambda value: value["resource_identity"].update(
            process_start_time=987654, containment_id="job:forged"))
        self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "started.*identity|identity.*started"):
            self.evaluate()

    def test_missing_executable_is_invalid(self):
        body = self.load_manifest(); Path(body["canonical_executables"]["python.exe"]).unlink()
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "missing"):
            self.evaluate()

    def test_nonfile_executable_is_invalid(self):
        body = self.load_manifest(); path = Path(body["canonical_executables"]["python.exe"]); path.unlink(); path.mkdir()
        with self.assertRaises(EVALUATOR.EvaluationError):
            self.evaluate()

    def test_noncanonical_executable_is_invalid(self):
        body = self.load_manifest(); path = Path(body["canonical_executables"]["python.exe"])
        body["canonical_executables"]["python.exe"] = str(path.parent / ".." / path.parent.name / path.name); self.save_manifest(body)
        with self.assertRaisesRegex(EVALUATOR.EvaluationError, "canonical direct"):
            self.evaluate()

    def test_runbook_freezes_templates_denominators_and_frame_contract(self):
        text = (ROOT / "docs" / "DOGFOOD_RUNBOOK.md").read_text(encoding="utf-8")
        for template_id in EVALUATOR.TEMPLATES:
            self.assertEqual(text.count(f"| {template_id} |"), 1, template_id)
        for required in (
            "At least **50 initialized runs**",
            "at least **5 active local-calendar days**",
            "Execute each template **exactly twice**",
            "24 fixed-template runs total",
            "OBVERI_EVENT_V1\\t<canonical-single-line-json>\\n",
            "nearest-rank p95",
            "Any failed or invalid gate is `NO_GO`",
            "there are no exclusions",
            "dedicated empty directory",
            "--locator-root",
            "--campaign-id",
            "started event is the identity authority",
            "wrapper DWORD `130`",
            "T02 is structurally fixed to `7`",
            "append-only authoritative locator discovery",
            "must not preallocate or guess future run IDs",
            "$env:LOCALAPPDATA = $CampaignDir",
            "export LOCALAPPDATA=\"$CAMPAIGN_DIR\"",
            "does not configure a campaign",
            "PID reuse",
            "closed independent locator inventory",
        ):
            self.assertIn(required, text)

    def test_cli_requires_operator_locator_root_and_campaign_id(self):
        with self.assertRaises(SystemExit):
            EVALUATOR.main([str(self.manifest)])


def canonical_frame(event):
    return b"OBVERI_EVENT_V1\t" + canonical(event, True)


if __name__ == "__main__":
    unittest.main()
