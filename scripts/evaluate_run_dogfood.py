#!/usr/bin/env python3
"""Deterministic, read-only evaluator for the frozen Obveri run v7 cohort.

The evaluator never executes a workload.  It consumes a strict cohort manifest and
local evidence files, validates every initialized stream/receipt/output capture,
and emits one canonical JSON result.  Any unknown key or unverifiable claim fails
closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from obveri.run_command import validate_run_document, verify_committed_receipt  # noqa: E402

MANIFEST_KEYS = {"schema_version", "cohort_id", "frozen_before_day1", "obveri_repository_id", "canonical_executables", "initialized_record_ids", "records", "preflight_diagnostics", "initialization_blocked", "open_high_critical_defects"}
EXECUTABLE_KEYS = {"python.exe", "git.exe", "uv.exe", "node.exe"}
RECORD_KEYS = {"record_id", "locator_path", "jsonl_path", "stdout_path", "stderr_path", "stdin_path", "command_argv", "command_cwd", "resource_identity", "expected_child_exit_code", "wrapper_exit_dword", "elapsed_ms", "scored_execution", "real_ctrl_c_delivered", "manual_broker_operation", "review"}
IDENTITY_KEYS = {"pid", "process_start_time", "containment_id"}
REVIEW_KEYS = {"criteria", "next_action"}
NEXT_ACTIONS = {"none", "use_windows", "retry_exact", "inspect_locator", "inspect_receipt", "free_declared_port", "correct_input", "escalate_evidence"}
CAMPAIGN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
LOCATOR_NAME_RE = re.compile(r"obveri-run-([1-9][0-9]*)\.v1\.json")
ELAPSED_TOLERANCE_MS = 0.001
REPARSE_POINT_ATTRIBUTE = 0x400
TEMPLATES: dict[str, dict[str, Any]] = {
    "T01": {"exe": "python.exe", "args": ["-c", "print('obveri-smoke')"], "stdin": b"", "timeout": 30, "category": "short", "exit": 0},
    "T02": {"exe": "python.exe", "args": ["-c", "import sys; sys.exit(7)"], "stdin": b"", "timeout": 30, "category": "nonzero", "exit": 7},
    "T03": {"exe": "python.exe", "args": ["-c", "import ctypes; ctypes.windll.kernel32.ExitProcess(259)"], "stdin": b"", "timeout": 30, "category": "nonzero", "exit": 259},
    "T04": {"exe": "python.exe", "args": ["-c", "import sys; print(sys.stdin.readline().strip())"], "stdin": b"dogfood-input\n", "timeout": 30, "category": "short", "exit": 0},
    "T05": {"exe": "python.exe", "args": ["-c", "import sys; print('out'); print('err', file=sys.stderr)"], "stdin": b"", "timeout": 30, "category": "short", "exit": 0},
    "T06": {"exe": "python.exe", "args": ["-c", "import time; time.sleep(2)"], "stdin": b"", "timeout": 10, "category": "short", "exit": 0},
    "T07": {"exe": "python.exe", "args": ["-m", "unittest", "discover", "-s", "tests", "-p", "test_cli.py"], "stdin": b"", "timeout": 120, "category": "short", "exit": 0},
    "T08": {"exe": "python.exe", "args": ["-m", "compileall", "-q", "src"], "stdin": b"", "timeout": 120, "category": "short", "exit": 0},
    "T09": {"exe": "git.exe", "args": ["status", "--short"], "stdin": b"", "timeout": 30, "category": "short", "exit": 0},
    "T10": {"exe": "git.exe", "args": ["diff", "--check"], "stdin": b"", "timeout": 30, "category": "short", "exit": 0},
    "T11": {"exe": "uv.exe", "args": ["lock", "--check"], "stdin": b"", "timeout": 60, "category": "short", "exit": 0},
    "T12": {"exe": "node.exe", "args": ["-e", "console.log('obveri-node')"], "stdin": b"", "timeout": 30, "category": "short", "exit": 0},
}

class EvaluationError(ValueError):
    pass

def canonical(value: Any, newline: bool = False) -> bytes:
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return raw + (b"\n" if newline else b"")

def exact_object(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise EvaluationError(f"{label} has an invalid shape")
    return value

def absolute_file(base: Path, value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise EvaluationError(f"{label} path is invalid")
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    path = path.resolve(strict=True)
    if not path.is_file() or path.is_symlink():
        raise EvaluationError(f"{label} is not a direct regular file")
    return path

def canonical_absolute_file(value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise EvaluationError(f"{label} path is invalid")
    path = Path(value)
    if not path.is_absolute():
        raise EvaluationError(f"{label} path is not absolute")
    try:
        metadata = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise EvaluationError(f"{label} is missing") from exc
    if (resolved != path or not path.is_file() or path.is_symlink()
            or bool(getattr(metadata, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE)):
        raise EvaluationError(f"{label} is not a canonical direct regular file")
    return resolved


def load_exact_json(path: Path, label: str) -> Any:
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise EvaluationError(f"{label} is not valid JSON") from exc
    try:
        encoded = canonical(value, newline=raw.endswith(b"\n"))
    except (TypeError, ValueError) as exc:
        raise EvaluationError(f"{label} contains nonfinite or unsupported JSON values") from exc
    if encoded != raw:
        raise EvaluationError(f"{label} is not canonical JSON")
    return value

def parse_events(path: Path) -> list[dict[str, Any]]:
    raw = path.read_bytes()
    if not raw or not raw.endswith(b"\n") or b"\r" in raw:
        raise EvaluationError("JSONL must contain canonical LF-terminated records")
    events = []
    for line in raw.splitlines(keepends=True):
        try:
            event = json.loads(line)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise EvaluationError("JSONL contains an invalid event") from exc
        if canonical(event, newline=True) != line:
            raise EvaluationError("JSONL event is not canonical")
        try:
            validate_run_document("event", event)
        except ValueError as exc:
            raise EvaluationError(f"event schema failed: {exc}") from exc
        events.append(event)
    names = [event["event"] for event in events]
    if len(events) not in {2, 3} or names[0] != "initialized" or names[-1] not in {"completed", "blocked", "failed"} or (len(events) == 3) != (names[1] == "started"):
        raise EvaluationError("event stream cardinality/order is invalid")
    identity = (events[0]["run_id"], events[0]["lease_id"], events[0]["wrapper_pid"])
    if any((event["run_id"], event["lease_id"], event["wrapper_pid"]) != identity for event in events):
        raise EvaluationError("event stream identity changed")
    return events


def parse_authoritative_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}(?:Z|[+-][0-9]{2}:[0-9]{2})", value
    ):
        raise EvaluationError(f"{label} clock is not a strict timezone-bearing timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError as exc:
        raise EvaluationError(f"{label} clock is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise EvaluationError(f"{label} clock lacks a timezone")
    return parsed


def discover_campaign_locators(locator_root: Path, campaign_id: str) -> tuple[dict[str, Path], int]:
    """Discover the denominator independently of every manifest-selected path."""
    if not isinstance(campaign_id, str) or CAMPAIGN_ID_RE.fullmatch(campaign_id) is None:
        raise EvaluationError("frozen campaign identifier is invalid")
    if not locator_root.is_absolute():
        raise EvaluationError("operator locator root must be an absolute canonical directory")
    try:
        root_metadata = locator_root.lstat()
        resolved_root = locator_root.resolve(strict=True)
    except OSError as exc:
        raise EvaluationError("operator locator root is missing") from exc
    if (resolved_root != locator_root or not resolved_root.is_dir() or locator_root.is_symlink()
            or bool(getattr(root_metadata, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE)):
        raise EvaluationError("operator locator root must be an absolute canonical direct directory")
    campaign_dir = resolved_root / campaign_id
    try:
        campaign_metadata = campaign_dir.lstat()
        resolved_campaign = campaign_dir.resolve(strict=True)
    except OSError as exc:
        raise EvaluationError("selected frozen campaign locator directory is missing") from exc
    if (resolved_campaign != campaign_dir or not resolved_campaign.is_dir() or campaign_dir.is_symlink()
            or bool(getattr(campaign_metadata, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE)):
        raise EvaluationError("selected frozen campaign locator directory is invalid")
    discovered: dict[str, Path] = {}
    all_run_ids: set[str] = set()
    initialization_blocked = 0
    try:
        entries = sorted(resolved_campaign.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise EvaluationError("selected frozen campaign locator directory is unreadable") from exc
    for path in entries:
        match = LOCATOR_NAME_RE.fullmatch(path.name)
        try:
            path_metadata = path.lstat()
        except OSError as exc:
            raise EvaluationError("selected campaign contains an unreadable locator evidence entry") from exc
        if (match is None or not path.is_file() or path.is_symlink()
                or bool(getattr(path_metadata, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE)):
            raise EvaluationError("selected campaign contains a malformed locator evidence entry")
        locator = load_exact_json(path, "independent locator")
        try:
            validate_run_document("locator", locator)
        except ValueError as exc:
            raise EvaluationError(f"independent locator schema failed: {exc}") from exc
        if (locator["wrapper_pid"] != int(match.group(1))
                or canonical_absolute_file(locator["locator_path"], "independent locator path") != path):
            raise EvaluationError("independent locator filename/path binding failed")
        run_id = locator["run_id"]
        if run_id in all_run_ids:
            raise EvaluationError("independent locator inventory contains duplicate run IDs across initialized and initialization-blocked evidence")
        all_run_ids.add(run_id)
        if locator["phase"] == "initialization_blocked":
            initialization_blocked += 1
            continue
        if locator["phase"] not in {"initialized", "terminal"} or locator["result_jsonl"] is None:
            raise EvaluationError("independent campaign contains a stale pre-initialized locator")
        result_path = Path(locator["result_jsonl"])
        try:
            result_metadata = result_path.lstat()
            resolved_result = result_path.resolve(strict=True)
        except OSError as exc:
            raise EvaluationError("independent locator result stream is missing") from exc
        if (not result_path.is_absolute() or resolved_result != result_path or not resolved_result.is_file()
                or result_path.is_symlink()
                or bool(getattr(result_metadata, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE)):
            raise EvaluationError("independent locator result stream is not a canonical direct regular file")
        discovered[run_id] = path
    return discovered, initialization_blocked


def command_digest(argv: list[str], cwd: str) -> str:
    return hashlib.sha256(canonical({"argv": argv, "cwd": cwd})).hexdigest()


def verify_receipt(path: Path, terminal: dict[str, Any], identity: dict[str, Any], expected_command_digest: str) -> dict[str, Any]:
    closeout = {
        "lease_id": terminal["lease_id"], "state": "CLOSED", **identity,
        "candidate_digest": terminal["candidate_digest"], "cleanup_verified": True,
        "receipt_digest": terminal["receipt_digest"], "receipt_path": str(path),
    }
    try:
        body = verify_committed_receipt(
            closeout, lease_id=terminal["lease_id"], candidate=terminal["candidate_digest"],
            identity=identity, receipts_directory=path.parent,
        )
    except ValueError as exc:
        raise EvaluationError(f"receipt verification failed: {exc}") from exc
    if body["command_digest"] != expected_command_digest:
        raise EvaluationError("receipt command digest binding failed")
    return body

def verify_and_remove_wrapper_frames(stderr: bytes, events: list[dict[str, Any]]) -> bytes:
    """Verify the external wrapper protocol before returning child stderr bytes.

    The runtime externally emits only initialized and terminal frames.  Treat every
    line beginning with the reserved wrapper prefix as framing (including malformed
    delimiters), so duplicates, child lookalikes, partial frames, and stale payloads
    cannot be silently reclassified as child output.
    """
    prefix = b"OBVERI_EVENT_V1"
    lines = stderr.splitlines(keepends=True)
    frame_lines = [line for line in lines if line.startswith(prefix)]
    expected = [
        prefix + b"\t" + canonical(events[0], newline=True),
        prefix + b"\t" + canonical(events[-1], newline=True),
    ]
    if frame_lines != expected:
        raise EvaluationError("raw stderr wrapper framing does not exactly match initialized and terminal events")
    return b"".join(line for line in lines if not line.startswith(prefix))

def local_day(event: dict[str, Any]) -> str:
    instant = datetime.fromisoformat(event["invoked_at"][:-1] + "+00:00")
    return (instant + timedelta(minutes=event["invoked_timezone_offset_minutes"])).date().isoformat()

def expected_machine_action(terminal: dict[str, Any]) -> str:
    if terminal["event"] == "completed":
        return "none"
    action = terminal["error"]["next_action"]
    if action not in NEXT_ACTIONS:
        raise EvaluationError("terminal maps outside the frozen next-action set")
    return action

def template_predicate(template_id: str, record: dict[str, Any], events: list[dict[str, Any]], stdout: bytes, stderr_after_frames: bytes, stdin: bytes, executables: dict[str, str]) -> list[str]:
    reasons: list[str] = []
    spec = TEMPLATES[template_id]
    expected_argv = [executables[spec["exe"]], *spec["args"]]
    if record["command_argv"] != expected_argv or stdin != spec["stdin"]:
        reasons.append("immutable command/stdin changed")
    terminal = events[-1]
    if terminal["event"] != "completed" or terminal["outcome"] != "child_exited" or terminal["child_exit_code"] != spec["exit"] or record["wrapper_exit_dword"] != spec["exit"]:
        reasons.append("exit/event predicate failed")
    elapsed = record["elapsed_ms"]
    if type(elapsed) not in {int, float} or not math.isfinite(elapsed) or elapsed < 0 or elapsed > spec["timeout"] * 1000:
        reasons.append("timeout predicate failed")
    if template_id == "T01" and stdout not in {b"obveri-smoke\n", b"obveri-smoke\r\n"}:
        reasons.append("stdout predicate failed")
    if template_id == "T04" and stdout not in {b"dogfood-input\n", b"dogfood-input\r\n"}:
        reasons.append("stdout predicate failed")
    if template_id == "T05":
        if stdout not in {b"out\n", b"out\r\n"} or b"err" not in stderr_after_frames:
            reasons.append("output predicate failed")
    if template_id == "T06" and elapsed < 1800:
        reasons.append("elapsed predicate failed")
    if template_id == "T07" and b"OK" not in stdout + stderr_after_frames:
        reasons.append("unittest predicate failed")
    if template_id == "T09" and (stdout != b"" or stderr_after_frames != b""):
        reasons.append("clean-worktree predicate failed")
    if template_id == "T10" and (stdout != b"" or stderr_after_frames != b""):
        reasons.append("diff predicate failed")
    if template_id == "T12" and stdout not in {b"obveri-node\n", b"obveri-node\r\n"}:
        reasons.append("stdout predicate failed")
    return sorted(set(reasons))

def percentile(values: list[float], fraction: float) -> float:
    return sorted(values)[math.ceil(fraction * len(values)) - 1]

def evaluate(manifest_path: Path, locator_root: Path, campaign_id: str) -> dict[str, Any]:
    manifest_path = manifest_path.resolve(strict=True)
    manifest = exact_object(load_exact_json(manifest_path, "manifest"), MANIFEST_KEYS, "manifest")
    if manifest["schema_version"] != 1 or manifest["frozen_before_day1"] is not True:
        raise EvaluationError("manifest is not a frozen v1 cohort")
    if manifest["cohort_id"] != campaign_id:
        raise EvaluationError("manifest cohort does not match the explicit frozen campaign identifier")
    discovered_locators, discovered_initialization_blocked = discover_campaign_locators(locator_root, campaign_id)
    counters = (manifest["preflight_diagnostics"], manifest["initialization_blocked"], manifest["open_high_critical_defects"])
    if any(type(value) is not int or value < 0 for value in counters):
        raise EvaluationError("manifest counters are invalid")
    if manifest["initialization_blocked"] != discovered_initialization_blocked:
        raise EvaluationError("manifest initialization-blocked count differs from independent locator evidence")
    repo = manifest["obveri_repository_id"]
    if not isinstance(repo, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", repo):
        raise EvaluationError("frozen Obveri repository ID is invalid")
    executables = exact_object(manifest["canonical_executables"], EXECUTABLE_KEYS, "canonical executables")
    for name, text in executables.items():
        if not isinstance(text, str) or not Path(text).is_absolute() or Path(text).name.casefold() != name:
            raise EvaluationError("canonical executable mapping is invalid")
        try:
            resolved = Path(text).resolve(strict=True)
        except OSError as exc:
            raise EvaluationError(f"canonical executable {name} is missing") from exc
        if str(resolved) != text or not resolved.is_file() or resolved.is_symlink() or resolved.suffix.casefold() != ".exe":
            raise EvaluationError(f"canonical executable {name} is not a canonical direct .exe file")
    records, inventory = manifest["records"], manifest["initialized_record_ids"]
    if type(records) is not list:
        raise EvaluationError("manifest records are invalid")
    manifest_record_ids = []
    for raw in records:
        if type(raw) is not dict or not isinstance(raw.get("record_id"), str) or not raw["record_id"]:
            raise EvaluationError("manifest record IDs are invalid")
        manifest_record_ids.append(raw["record_id"])
    if type(inventory) is not list or any(not isinstance(item, str) or not item for item in inventory):
        raise EvaluationError("frozen initialized run inventory is invalid")
    if (len(set(manifest_record_ids)) != len(manifest_record_ids)
            or len(set(inventory)) != len(inventory)):
        raise EvaluationError("initialized record IDs must be unique")
    discovered_ids = set(discovered_locators)
    if set(manifest_record_ids) != set(inventory) or set(inventory) != discovered_ids:
        raise EvaluationError("manifest records, frozen inventory, and independent locator inventory differ")
    if len(records) < 50:
        raise EvaluationError("initialized cohort denominator must be at least 50")
    seen_ids: set[str] = set()
    template_slots: Counter[tuple[str, int]] = Counter()
    categories: Counter[str] = Counter(); days: Counter[str] = Counter()
    clients: set[str] = set(); repositories: set[str] = set()
    started_count = cleanup_success = interrupt_count = interrupt_cleanup = orphan_failures = actionable = manual = 0
    latencies: list[float] = []
    intervals: defaultdict[str, list[tuple[datetime, datetime]]] = defaultdict(list)
    blockers: Counter[str] = Counter()
    template_failures: defaultdict[str, list[str]] = defaultdict(list)
    base = manifest_path.parent
    for index, raw_record in enumerate(records):
        record = exact_object(raw_record, RECORD_KEYS, f"record[{index}]")
        record_id = record["record_id"]
        if not isinstance(record_id, str) or not record_id or record_id in seen_ids:
            raise EvaluationError("record IDs must be unique non-empty strings")
        seen_ids.add(record_id)
        if record_id not in inventory:
            raise EvaluationError("record is absent from the frozen initialized inventory")
        review = exact_object(record["review"], REVIEW_KEYS, "review")
        if type(review["criteria"]) is not list or len(review["criteria"]) != 5 or any(type(item) is not bool for item in review["criteria"]) or review["next_action"] not in NEXT_ACTIONS:
            raise EvaluationError("review must contain exactly five booleans and one frozen next action")
        locator_path = absolute_file(base, record["locator_path"], "locator")
        if locator_path != discovered_locators[record_id]:
            raise EvaluationError("manifest locator path does not match independent locator inventory")
        jsonl_path = absolute_file(base, record["jsonl_path"], "JSONL")
        locator = load_exact_json(locator_path, "locator")
        try:
            validate_run_document("locator", locator)
        except ValueError as exc:
            raise EvaluationError(f"locator schema failed: {exc}") from exc
        if locator["phase"] != "terminal" or Path(locator["result_jsonl"]).resolve() != jsonl_path:
            raise EvaluationError("initialized run has stale/missing terminal locator")
        if locator["run_id"] != record_id:
            raise EvaluationError("record ID does not equal the independently discovered initialized run ID")
        events = parse_events(jsonl_path); terminal = events[-1]
        for event in events:
            if event["wrapper_pid"] != locator["wrapper_pid"]:
                raise EvaluationError("event wrapper PID does not match the independently discovered locator filename/PID")
            if canonical_absolute_file(event["locator_path"], "event locator") != locator_path:
                raise EvaluationError("event locator path does not match the independently discovered locator")
            if canonical_absolute_file(event["result_jsonl"], "event result stream") != jsonl_path:
                raise EvaluationError("event result path does not match the locator-selected JSONL")
        if locator["run_id"] != terminal["run_id"] or locator["lease_id"] != terminal["lease_id"] or locator["terminal_event"] != terminal["event"]:
            raise EvaluationError("locator and terminal event disagree")
        initialized, started = events[0], (events[1] if len(events) == 3 else None)
        if any(value is None for value in (initialized["client_id"], initialized["repository_id"], initialized["workload_category"])):
            raise EvaluationError("dogfood metadata is missing")
        clients.add(initialized["client_id"]); repositories.add(initialized["repository_id"])
        category = initialized["workload_category"]; categories[category] += 1; days[local_day(initialized)] += 1
        if any(event[key] != initialized[key] for event in events for key in ("client_id", "repository_id", "workload_category", "template_id", "concurrency_scenario_id")):
            raise EvaluationError("immutable run metadata changed")
        stdout = absolute_file(base, record["stdout_path"], "stdout").read_bytes()
        stderr = absolute_file(base, record["stderr_path"], "stderr").read_bytes()
        stdin = absolute_file(base, record["stdin_path"], "stdin").read_bytes()
        stderr_clean = verify_and_remove_wrapper_frames(stderr, events)
        elapsed = record["elapsed_ms"]
        if type(elapsed) not in {int, float} or not math.isfinite(elapsed) or elapsed < 0:
            raise EvaluationError("elapsed_ms must be finite and non-negative")
        derived_elapsed = None
        if started is not None:
            active_at = parse_authoritative_time(started["active_at"], "started active_at")
            terminal_at = parse_authoritative_time(terminal["occurred_at"], "terminal occurred_at")
            if terminal_at < active_at:
                raise EvaluationError("terminal clock precedes authoritative active clock")
            derived_elapsed = (terminal_at - active_at).total_seconds() * 1000.0
            if not math.isfinite(derived_elapsed):
                raise EvaluationError("authoritative elapsed interval is nonfinite")
            if abs(float(elapsed) - derived_elapsed) > ELAPSED_TOLERANCE_MS:
                raise EvaluationError("manifest elapsed_ms does not equal the authoritative event interval")
        if category == "server":
            if derived_elapsed is None or derived_elapsed < 60000:
                raise EvaluationError("every server run must have an authoritative interval of at least 60000ms")
        argv, cwd_text = record["command_argv"], record["command_cwd"]
        if type(argv) is not list or not argv or any(not isinstance(item, str) or not item for item in argv):
            raise EvaluationError("command argv is invalid")
        if not isinstance(cwd_text, str) or not Path(cwd_text).is_absolute():
            raise EvaluationError("command cwd is invalid")
        try:
            cwd = Path(cwd_text).resolve(strict=True); executable = Path(argv[0]).resolve(strict=True)
        except OSError as exc:
            raise EvaluationError("command cwd or executable is missing") from exc
        if str(cwd) != cwd_text or not cwd.is_dir():
            raise EvaluationError("command cwd is not a canonical directory")
        if str(executable) != argv[0] or not executable.is_file() or executable.is_symlink() or executable.suffix.casefold() != ".exe":
            raise EvaluationError("command executable is not a canonical direct .exe file")
        if started is None:
            if record["resource_identity"] is not None or terminal["receipt_path"] is not None:
                raise EvaluationError("unstarted evidence cannot claim resource identity or receipt")
            identity = None
        else:
            manifest_identity = exact_object(record["resource_identity"], IDENTITY_KEYS, "resource identity")
            identity = {key: started[key] for key in IDENTITY_KEYS}
            if manifest_identity != identity:
                raise EvaluationError("manifest resource identity does not match authoritative started identity")
            if any(terminal[key] != started[key] for key in IDENTITY_KEYS):
                raise EvaluationError("terminal resource identity does not match authoritative started identity")
            for key in ("active_at", "start_evidence_source", "start_latency_ms"):
                if terminal[key] != started[key]:
                    raise EvaluationError(f"terminal {key} does not preserve authoritative started state")
            if terminal["candidate_digest"] != started["candidate_digest"]:
                raise EvaluationError("terminal candidate digest does not match authoritative started candidate")
            if terminal["resolved_executable"] != started["resolved_executable"]:
                raise EvaluationError("terminal resolved executable does not match authoritative started executable")
            if started["resolved_executable"] != argv[0]:
                raise EvaluationError("started resolved executable does not bind to argv[0]")
        expected_exit = record["expected_child_exit_code"]
        template_id = initialized["template_id"]
        if category == "nonzero":
            if type(expected_exit) is not int or expected_exit <= 0 or expected_exit > 0xffffffff:
                raise EvaluationError("nonzero workload must freeze a nonzero expected child code")
            if template_id in {"T02", "T03"} and expected_exit != TEMPLATES[template_id]["exit"]:
                raise EvaluationError("frozen template nonzero exit expectation changed")
            if terminal["event"] != "completed" or terminal["outcome"] != "child_exited" or terminal["child_exit_code"] != expected_exit:
                raise EvaluationError("nonzero workload child code does not match its frozen expectation")
        elif expected_exit is not None:
            raise EvaluationError("only nonzero workloads may freeze an expected child code")
        wrapper_exit = record["wrapper_exit_dword"]
        if type(wrapper_exit) is not int or not 0 <= wrapper_exit <= 0xffffffff:
            raise EvaluationError("wrapper exit DWORD is invalid")
        if category == "interrupt":
            if wrapper_exit != 130:
                raise EvaluationError("every interrupt workload must have wrapper exit DWORD 130")
            if (terminal["event"], terminal["outcome"], terminal["termination_reason"], terminal["child_exit_code"], terminal["cleanup_verified"], terminal["final_state"]) != (
                "completed", "interrupted", "user_interrupt", None, True, "CLOSED"
            ) or terminal["receipt_path"] is None:
                raise EvaluationError("interrupt workload lacks frozen termination/cleanup evidence")
        expected_digest = command_digest(argv, cwd_text)
        if terminal["receipt_path"] is None:
            if locator["receipt_path"] is not None:
                raise EvaluationError("terminal locator receipt must be null when the terminal has no receipt")
        else:
            terminal_receipt_path = canonical_absolute_file(terminal["receipt_path"], "terminal receipt")
            locator_receipt_path = canonical_absolute_file(locator["receipt_path"], "locator receipt")
            if locator_receipt_path != terminal_receipt_path:
                raise EvaluationError("locator receipt path does not match the terminal receipt path")
        if terminal["receipt_path"] is not None and identity is not None:
            receipt_path = terminal_receipt_path
            verify_receipt(receipt_path, terminal, identity, expected_digest)
        template_id, slot = initialized["template_id"], record["scored_execution"]
        if template_id is None:
            if slot is not None:
                raise EvaluationError("non-template run has a scored slot")
        else:
            if template_id not in TEMPLATES or type(slot) is not int or slot not in {1, 2}:
                raise EvaluationError("template ID/scored execution is invalid")
            template_slots[(template_id, slot)] += 1
            if category != TEMPLATES[template_id]["category"] or initialized["concurrency_scenario_id"] is not None:
                raise EvaluationError("template category metadata changed")
            template_failures[template_id].extend(template_predicate(template_id, record, events, stdout, stderr_clean, stdin, executables))
        if type(record["manual_broker_operation"]) is not bool or type(record["real_ctrl_c_delivered"]) is not bool:
            raise EvaluationError("boolean run claims are invalid")
        manual += int(record["manual_broker_operation"])
        if category == "interrupt":
            interrupt_count += 1
            if not record["real_ctrl_c_delivered"]:
                raise EvaluationError("interrupt run lacks real Ctrl+C evidence")
        elif record["real_ctrl_c_delivered"]:
            raise EvaluationError("Ctrl+C evidence is attached to a non-interrupt run")
        if all(review["criteria"]) and review["next_action"] == expected_machine_action(terminal): actionable += 1
        if terminal["error"] is not None: blockers[terminal["error"]["code"]] += 1
        if started is not None:
            started_count += 1
            if started["repository_id"] == repo: latencies.append(float(started["start_latency_ms"]))
            verified = terminal["cleanup_verified"] is True and terminal["final_state"] == "CLOSED" and terminal["receipt_path"] is not None
            if verified:
                schedule, observations = terminal["cleanup_observation_schedule_seconds"], terminal["cleanup_observations"]
                if schedule != [0, 2, 30] or [item["offset_seconds"] for item in observations] != schedule or any(not item["pid_absent"] or not item["declared_ports_bindable"] or not item["offset_seconds"] * 1000 <= item["elapsed_ms"] <= item["offset_seconds"] * 1000 + 1000 for item in observations):
                    verified = False
            if verified:
                cleanup_success += 1
                if category == "interrupt": interrupt_cleanup += 1
            else:
                orphan_failures += 1
            if category == "concurrent":
                intervals[initialized["concurrency_scenario_id"]].append((
                    parse_authoritative_time(started["active_at"], "concurrent active_at"),
                    parse_authoritative_time(terminal["occurred_at"], "concurrent terminal occurred_at"),
                ))
    expected_slots = Counter({(template_id, slot): 1 for template_id in TEMPLATES for slot in (1, 2)})
    if template_slots != expected_slots:
        raise EvaluationError("each frozen template must have exactly two scored executions")
    if set(inventory) != seen_ids:
        raise EvaluationError("frozen initialized inventory and evidence records differ")
    active_days = {day for day, count in days.items() if count >= 3}
    overlapping_scenarios = 0
    for values in intervals.values():
        if len(values) >= 2 and any(max(a[0], b[0]) <= min(a[1], b[1]) for i, a in enumerate(values) for b in values[i + 1:]):
            overlapping_scenarios += 1
    if not latencies:
        raise EvaluationError("Obveri latency population is empty")
    ordered = sorted(latencies)
    midpoint = len(ordered) // 2
    median = ordered[midpoint] if len(ordered) % 2 else (ordered[midpoint - 1] + ordered[midpoint]) / 2
    p95 = percentile(ordered, .95)
    coverage_ok = len(active_days) >= 5 and len(clients) >= 2 and len(repositories) >= 2 and categories["short"] >= 10 and categories["server"] >= 10 and categories["nonzero"] >= 5 and categories["interrupt"] >= 5 and overlapping_scenarios >= 3
    cleanup_rate = cleanup_success / started_count if started_count else 0.0
    actionable_rate = actionable / len(records)
    failed_templates = {key: sorted(set(template_failures[key])) for key in sorted(TEMPLATES) if template_failures[key]}
    template_passing = len(TEMPLATES) - len(failed_templates)
    gates = {
        "initialized_denominator_at_least_50": len(records) >= 50,
        "coverage": coverage_ok,
        "manual_broker_operations_zero": manual == 0,
        "verified_cleanup_at_least_95_percent": cleanup_rate >= .95,
        "zero_orphan_or_port_failures": orphan_failures == 0,
        "actionable_at_least_90_percent": actionable_rate >= .90,
        "interrupt_cleanup_100_percent": interrupt_count > 0 and interrupt_cleanup == interrupt_count,
        "median_latency_at_most_3000_ms": median <= 3000,
        "p95_latency_at_most_10000_ms": p95 <= 10000,
        "template_compatibility_at_least_11_of_12": template_passing >= 11,
        "no_open_high_critical_defects": manifest["open_high_critical_defects"] == 0,
    }
    result = {
        "schema_version": 1,
        "cohort_id": manifest["cohort_id"],
        "decision": "GO" if all(gates.values()) else "NO_GO",
        "gates": gates,
        "metrics": {
            "initialized_denominator": len(records), "started_denominator": started_count,
            "verified_cleanup_successes": cleanup_success, "verified_cleanup_rate": cleanup_rate,
            "interrupt_denominator": interrupt_count, "interrupt_cleanup_successes": interrupt_cleanup,
            "actionable_successes": actionable, "actionable_rate": actionable_rate,
            "template_passing": template_passing, "template_denominator": 12,
            "failed_templates": failed_templates,
            "active_local_days": len(active_days), "clients": len(clients), "repositories": len(repositories),
            "overlapping_concurrency_scenarios": overlapping_scenarios,
            "latency_population": len(latencies), "median_start_latency_ms": median, "p95_start_latency_ms": p95,
            "manual_broker_operations": manual, "orphan_or_port_failures": orphan_failures,
            "workload_categories": dict(sorted(categories.items())), "blocker_codes": dict(sorted(blockers.items())),
            "preflight_diagnostics": manifest["preflight_diagnostics"], "initialization_blocked": manifest["initialization_blocked"],
        },
    }
    return result

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--locator-root", required=True, type=Path,
                        help="operator-frozen absolute root containing <campaign-id>/obveri-run-*.v1.json")
    parser.add_argument("--campaign-id", required=True,
                        help="operator-frozen campaign directory and manifest cohort identifier")
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.manifest, args.locator_root, args.campaign_id)
    except (OSError, EvaluationError, ValueError) as exc:
        print(canonical({"schema_version": 1, "decision": "INVALID", "error": str(exc)}).decode(), file=sys.stdout)
        return 2
    print(canonical(result).decode(), file=sys.stdout)
    return 0 if result["decision"] == "GO" else 2

if __name__ == "__main__":
    raise SystemExit(main())
