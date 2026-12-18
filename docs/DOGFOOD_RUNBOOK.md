# Obveri dogfood runbook

## Frozen v7 `obveri run` dogfood cohort (Windows)

This protocol separates what can genuinely be frozen before day 1 from evidence that does not exist yet. Before day 1, freeze the canonical campaign ID, dedicated empty canonical locator root/campaign directory, T01–T12 templates, executable paths, eligible repositories and clients, scoring rules, and collection rules. Future randomly generated `run_id` values are **not** a pre-day-1 input: the operator must not preallocate or guess future run IDs. During collection, preserve every locator, JSONL, receipt, and raw stdin/stdout/stderr capture. Run only direct `.exe` targets after `obveri doctor` passes; a literal `--` is required. A missing executable or other prerequisite fails its template; substitution is forbidden.

### Cohort and prerequisites

- **Before day 1**, choose an operator-owned absolute canonical locator root and an explicit campaign identifier matching `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`. Create `<locator-root>/<campaign-id>/` as a dedicated empty directory and record/freeze both its canonical path and campaign ID outside the evaluator manifest. Do not share that campaign directory with another campaign or place non-locator files in it. Sibling campaign directories may coexist and are not part of the selected campaign.
- Treat that directory as **append-only authoritative locator discovery** for the campaign. At campaign end, stop all campaign invocations, close/freeze the directory, scan it independently, and only then build the final canonical evaluator manifest. Its `initialized_record_ids` and records must be generated from, or exactly mirror, the **closed independent locator inventory**. The manifest's `frozen_before_day1=true` marker certifies that the campaign configuration and scoring protocol were frozen; it does not claim that unknowable generated run IDs were frozen before execution.
- At least **50 initialized runs** form the closed denominator. Each manifest `record_id` is exactly its authoritative locator/event `run_id`, and every discovered initialized run remains in the denominator even when its terminal is blocked, failed, stale, or missing. More than 50 is valid, but exclusion from the inventory or evidence set is not. The evaluator independently scans the operator-supplied campaign directory and requires discovered run IDs, evidence files, manifest record IDs, and `initialized_record_ids` to be exactly equal. A `run_id` duplicated anywhere across initialized and initialization-blocked locators is invalid before count/branch handling.
- Collect runs on at least **5 active local-calendar days**. Derive the day from `invoked_at + invoked_timezone_offset_minutes`; a day is active only with at least 3 initialized runs.
- Use at least **2 non-null client IDs** and **2 non-null repository IDs** from the pre-frozen eligible sets. Freeze the Obveri repository ID before day 1.
- Non-overlapping workload counts are at least 10 `short`, 10 `server` records each having finite elapsed time of at least 60,000 ms, 5 expected-`nonzero`, 5 real-`interrupt`, and 3 distinct `concurrent` scenario IDs. Each `nonzero` record freezes a nonzero expected child DWORD in the final manifest; T02 freezes 7 and T03 freezes 259. Each counted concurrent scenario has at least two overlapping `[active_at, terminal occurred_at]` intervals.
- Every initialized run has one workload category plus non-null `client_id` and `repository_id`. Non-template server, interrupt and concurrent runs have `template_id=null`; only concurrent runs have a scenario ID.
- Every dogfood run uses `--cleanup-observe-seconds 0,2,30`. Preserve unresolved evidence; do not delete, exclude, replace or reinterpret a failed run.
- Run T09 in a dedicated clean fixture worktree derived from one of the two frozen cohort repositories.

### Per-invocation campaign setup

`obveri run` does not configure a campaign and has no campaign option. It writes its locator directly to `%LOCALAPPDATA%/obveri-run-<wrapper-pid>.v1.json`. Therefore each invocation must receive a **process-scoped** `LOCALAPPDATA` equal to the already-created `<locator-root>/<campaign-id>` directory. Keep the explicit registry, runtime root, result JSONL, receipts, and stdin/stdout/stderr captures outside this locator-only directory. Use a unique evidence/runtime directory and JSONL path per invocation.

PowerShell (set the environment only in the child process scope; fill every placeholder with a canonical absolute path):

```powershell
$CampaignDir = "C:/dogfood/locators/v7-dogfood"
$RunEvidence = "C:/dogfood/evidence/run-operator-sequence-001"
if (-not (Test-Path -LiteralPath $CampaignDir -PathType Container)) { throw "precreated campaign directory missing" }
New-Item -ItemType Directory -Force -Path $RunEvidence | Out-Null
$PreviousLocalAppData = $env:LOCALAPPDATA
try {
  $env:LOCALAPPDATA = $CampaignDir
  uv run obveri run --registry "$RunEvidence/registry.sqlite" `
    --runtime-root "$RunEvidence/runtime" --result-jsonl "$RunEvidence/events.jsonl" `
    --cleanup-observe-seconds 0,2,30 --client-id hermes --workload-category short `
    -- C:/Python311/python.exe -c "print('obveri-smoke')" `
    1> "$RunEvidence/stdout.bin" 2> "$RunEvidence/stderr.bin"
} finally {
  $env:LOCALAPPDATA = $PreviousLocalAppData
}
```

Bash/Git-Bash (use a subshell so the environment change is scoped to this invocation):

```bash
CAMPAIGN_DIR='C:/dogfood/locators/v7-dogfood'
RUN_EVIDENCE='C:/dogfood/evidence/run-operator-sequence-001'
test -d "$CAMPAIGN_DIR" && mkdir -p "$RUN_EVIDENCE" || exit 2
(
  export LOCALAPPDATA="$CAMPAIGN_DIR"
  uv run obveri run --registry "$RUN_EVIDENCE/registry.sqlite" \
    --runtime-root "$RUN_EVIDENCE/runtime" --result-jsonl "$RUN_EVIDENCE/events.jsonl" \
    --cleanup-observe-seconds 0,2,30 --client-id hermes --workload-category short \
    -- C:/Python311/python.exe -c "print('obveri-smoke')" \
    >"$RUN_EVIDENCE/stdout.bin" 2>"$RUN_EVIDENCE/stderr.bin"
)
```

Create and verify the empty campaign directory once before day 1, not before every invocation; recreating or cleaning it would erase the denominator. Sequential execution is the simplest operating mode. Concurrent invocations are allowed only when they have distinct wrapper PIDs and distinct runtime/result/capture paths. Because locator names are PID-derived, any PID reuse or locator-name collision within the campaign must stop collection and preserve the collision as invalid evidence—never overwrite, delete, or rename the earlier locator to make the campaign pass. Sequential execution reduces simultaneous path contention but does not waive the PID-uniqueness requirement.

### Immutable T01–T12 compatibility denominator

Execute each template **exactly twice** as scored execution 1 and 2: 24 fixed-template runs total. Set the matching `--template-id`. These runs use category `short`, except T02/T03 use `nonzero`.

| ID | Exact argv after `--` | stdin | Timeout | Expected wrapper / child / terminal | Immutable predicate |
|---|---|---|---:|---|---|
| T01 | `python.exe -c "print('obveri-smoke')"` | EOF | 30s | `0 / 0 / completed` | stdout is `obveri-smoke` followed by LF or CRLF |
| T02 | `python.exe -c "import sys; sys.exit(7)"` | EOF | 30s | `7 / 7 / completed` | no required output |
| T03 | `python.exe -c "import ctypes; ctypes.windll.kernel32.ExitProcess(259)"` | EOF | 30s | raw DWORD `259 / 259 / completed` | no required output |
| T04 | `python.exe -c "import sys; print(sys.stdin.readline().strip())"` | `dogfood-input` plus LF, then EOF | 30s | `0 / 0 / completed` | stdout is `dogfood-input` followed by LF or CRLF |
| T05 | `python.exe -c "import sys; print('out'); print('err', file=sys.stderr)"` | EOF | 30s | `0 / 0 / completed` | stdout is `out` followed by LF or CRLF; post-removal stderr contains `err` |
| T06 | `python.exe -c "import time; time.sleep(2)"` | EOF | 10s | `0 / 0 / completed` | elapsed time 1.8–10 seconds |
| T07 | `python.exe -m unittest discover -s tests -p test_cli.py` | EOF | 120s | `0 / 0 / completed` | captured output contains unittest `OK` |
| T08 | `python.exe -m compileall -q src` | EOF | 120s | `0 / 0 / completed` | exit/event predicate only; capture output unchanged |
| T09 | `git.exe status --short` | EOF | 30s | `0 / 0 / completed` | dedicated clean fixture; stdout empty; post-removal stderr empty |
| T10 | `git.exe diff --check` | EOF | 30s | `0 / 0 / completed` | stdout empty; post-removal stderr empty |
| T11 | `uv.exe lock --check` | EOF | 60s | `0 / 0 / completed` | exit/event predicate only; capture output unchanged |
| T12 | `node.exe -e "console.log('obveri-node')"` | EOF | 30s | `0 / 0 / completed` | stdout is `obveri-node` followed by LF or CRLF |

A template passes only when both scored executions satisfy every predicate. Compatibility is `passing templates / 12`; the gate is at least 11/12. Missing prerequisites fail, not shrink, the denominator. Diagnostic reruns may be reported but never replace either scored execution. No substitution, rerun-to-erase, denominator change, post-hoc exclusion or exception is allowed.

### Byte-exact output rule

The wrapper writes no stdout. Capture stdout and stderr as raw bytes. “Remove wrapper frames” means remove only complete stderr lines whose bytes exactly equal:

```text
OBVERI_EVENT_V1\t<canonical-single-line-json>\n
```

Every record's raw stderr must contain exactly two reserved-prefix lines, in order: the canonical `initialized` frame and the canonical terminal frame, byte-equal to those events in the authoritative JSONL. `started` is persisted only in JSONL and is not externally framed. A missing, duplicate, extra, reordered, malformed or mismatched reserved-prefix line is `INVALID`; a child line beginning with the reserved prefix is therefore not removable child output. Prefix/regex stripping, CRLF normalization and partial-line removal are forbidden. Compare child-stderr predicates against the residual raw bytes only after verifying and removing those exact two frames.

### Objective aggregation and evaluator

The initialized denominator is the complete independently discovered inventory of at least 50 locators that reached `initialized` under the frozen operator locator root and campaign ID. The root and campaign are required evaluator arguments, not paths selected by the manifest. The selected campaign directory is scanned in full; malformed files, globally duplicate run IDs (including duplicates across initialized and initialization-blocked locators), extra/missing locators, absent result streams, or any mismatch among discovered locator run IDs, evidence files, manifest record IDs, and `initialized_record_ids` is `INVALID`. Every locator filename is exactly `obveri-run-<wrapper_pid>.v1.json`; its PID equals the locator payload PID, and every initialized, started and terminal event PID equals that independently discovered locator PID. Every event-declared `locator_path` must resolve canonically to that run's independently discovered direct locator, and every event-declared `result_jsonl` must resolve canonically to the actual locator-selected direct JSONL. Redirecting all event paths together cannot change authority. A sibling directory belongs to a different campaign and is ignored only when a different explicit campaign ID selects it. The started/cleanup denominator is every stream containing `started`; a missing terminal is structurally invalid. Verified cleanup success requires terminal `cleanup_verified=true`, `final_state=CLOSED`, a content-addressed verified receipt whose broker cleanup proves `job_empty=true` and `job_active_processes=0`, and the complete `[0,2,30]` observation schedule. The terminal locator `receipt_path` must equal the canonical terminal/verified receipt path, or be null exactly when the outcome contract requires no receipt. Each observation must prove PID absence and all declared ports bindable with `target*1000 <= elapsed_ms <= target*1000+1000`. Any `POST_CLEANUP_OBSERVATION_FAILED`, unverified cleanup, receipt required by the terminal schema but absent, or missing, incomplete, false, late or exceptional PID/port observation independently fails the zero-orphan gate even when aggregate cleanup remains at least 95%.

For every started run, the started event is the identity authority and complete start-state authority: its `active_at`, `start_evidence_source`, `start_latency_ms`, `pid`, `process_start_time`, `containment_id`, candidate digest, and resolved executable are authoritative. Every one of those terminal fields must exactly equal started; the manifest identity mirror and verified receipt resource identity/candidate must also bind to started. Their schema types remain strict and numeric values must be finite. Changing only started or terminal evidence, or changing the receipt and manifest together, cannot override that authority. (The initialized event schema intentionally has null start-only fields; candidate continuity begins at authoritative `started` and is immutable through terminal and receipt.) Parse started `active_at` and terminal `occurred_at` as strict timezone-bearing timestamps, require terminal time not before active time, derive elapsed milliseconds from that interval, and require manifest `elapsed_ms` to match within 0.001 ms. Every server interval is at least 60,000 ms. Every interrupt-category record, template or not, has real Ctrl+C evidence, wrapper DWORD `130`, and exact `completed/interrupted/user_interrupt` plus verified cleanup evidence. Every nonzero record's terminal child DWORD equals its frozen expectation; T02 is structurally fixed to `7` and T03 to `259` in both the manifest expectation and authoritative terminal.

Interrupt cleanup uses every `interrupt` run and additionally requires evidence that Ctrl+C was really delivered. Latency includes **all** started runs in the frozen Obveri repository, with no warm-up exclusion. Sort `start_latency_ms`; median is the middle value or average of the middle pair, and nearest-rank p95 is item `ceil(0.95*N)` (one-indexed).

Actionability is scored for every initialized run by schema validation plus one independent reviewer. All five must be true:

1. schema/version validation passes;
2. stage/outcome/termination selects exactly one lifecycle interpretation;
3. state-required IDs, paths and digests are present;
4. success has a verified receipt, or one blocker maps to exactly one documented remediation;
5. the reviewer selects exactly one of `{none, use_windows, retry_exact, inspect_locator, inspect_receipt, free_declared_port, correct_input, escalate_evidence}` and agrees with the machine mapping.

Any missing criterion or disagreement is non-actionable. Preflight diagnostics and initialization-blocked locators are reported separately and never inserted into or removed from the initialized denominator.

Run the read-only evaluator (it never executes workloads):

```bash
uv run --no-sync python scripts/evaluate_run_dogfood.py \
  C:/absolute/path/to/frozen-manifest.json \
  --locator-root C:/absolute/operator-frozen/locator-root \
  --campaign-id v7-dogfood
```

Both operator arguments are mandatory. The evaluator scans only `<locator-root>/<campaign-id>/`; `cohort_id` in the manifest must equal the independently supplied campaign ID but cannot choose the root or campaign on its own.

The manifest is canonical JSON with exact schema enforced by the script. It freezes cohort ID, repository ID, four existing canonical direct regular `.exe` paths, the complete initialized run-ID inventory and at least 50 evidence records, separate preflight/initialization-blocked counts, and open High/Critical defect count. Each `record_id` equals its locator/event `run_id`; each record binds the independently discovered locator/JSONL plus stdin/stdout/stderr files, exact argv, canonical cwd, a mirror of the started-event resource identity, expected nonzero child code where applicable, wrapper DWORD, finite elapsed time, scored slot, Ctrl+C/manual-operation evidence, and the five-point review. The evaluator recomputes the broker's SHA-256 over canonical JSON `{argv,cwd}`, requires it to equal the verified receipt `command_digest`, binds receipt lease/candidate/resource identity directly to authoritative started evidence, and requires `started.resolved_executable` to equal canonical `argv[0]`. Unknown keys, noncanonical evidence, duplicate records, stale/missing terminals, manipulated metrics or clocks, receipt mismatch or denominator drift return `INVALID` and exit 2. Immutable template predicate failures instead fail that template and are reported by sorted template ID/reason.

### Go/no-go — no exclusions

`GO` requires every gate: 0 hand-authored broker/manual broker operations; verified cleanup at least 95% of all started runs with every failure diagnosed and zero falsely clean; zero orphan/occupied-port observation failures; zero silently downgraded candidate/authority failures; at least 90% actionable; 100% interrupt cleanup; Obveri median at most 3 seconds and nearest-rank p95 at most 10 seconds; at least 11/12 templates; and zero open High/Critical security or lifecycle defects. Publish counts, workload mix, latency distribution, blocker codes, cleanup rate, orphan count, manual interventions and top DX complaints. Any failed or invalid gate is `NO_GO`; there are no exclusions.

Use `python -m unittest discover -s tests -p 'test_*.py' -v` for the automated code gate. Remove isolated dogfood directories only after evidence review; never delete unresolved evidence.

## Purpose

Use Obveri while developing Obveri without turning the exercise into a claim of autonomous enforcement. This runbook is Windows-local, fail-closed and safe by default.

## Preconditions

- reviewed source checkout on a local filesystem;
- clean or explicitly inventoried working tree;
- `uv run obveri doctor` reports no `BLOCK` checks for the selected local paths;
- `uv run obveri --help` succeeds;
- no production environment, customer data or secrets are in scope;
- explicit storage path, write authorization and recovery plan;
- one write owner per worktree.

## Temporary evidence scope

For disposable development diagnosis, choose an explicit **temporary local registry**, for example:

```text
C:/Users/<user>/AppData/Local/Temp/obveri-dogfood/<run-id>/registry.sqlite
```

Opening a missing registry can create durable storage. Record the path and authorization. Do not point tests at an unknown, shared or production-like registry. Do not delete the directory while any request, lease or closeout outcome is blocked or indeterminate.

## Team Skill v1.3.0 release gate

The reviewed source distribution and checkout include `skills/` plus `scripts/install_team_skill.py`. Use that script for team onboarding instead of an overwrite-in-place copy. It requires an existing absolute non-redirected Hermes home and explicit absolute local readiness paths, recovers interrupted work before the doctor gate, binds doctor evidence to those exact paths before new Skill mutation, compares the complete reviewed Skill tree, records the Skill SHA-256/version, verifies an exact enabled-local discovery row against the same `HERMES_HOME`, and revalidates the live tree before commit.

Preserve the single JSON result. Only exit `0` with `TEAM_SKILL_READY` is install-ready evidence. `TARGET_EXISTS` requires inspection before an explicit `--replace`. Installation is serialized per profile and journaled before mutation: active interrupted work is conservatively rolled back before the next doctor gate, while verified work is full-tree checked again after verified journal persistence and before backup cleanup. `INSTALL_BUSY`, `FILESYSTEM_ERROR`, `RECOVERY_FAILED`, `ROLLBACK_FAILED`, `BACKUP_CLEANUP_FAILED`, `DOCTOR_BLOCKED`, `DOCTOR_INVALID`, `DOCTOR_UNAVAILABLE`, `INVALID_PATH`, `HERMES_DISCOVERY_FAILED` and `SKILL_INSTALL_BLOCKED` are stop conditions, not permission to copy manually or retry blindly.

The script installs Skill instructions only. It does not install the Obveri package, create or infer a Hermes profile, grant lifecycle authority, or permit production/customer/deployment effects. Use the `obveri` Skill.

## Step 1 — Discover commands

```bash
uv run obveri --version
uv run obveri --help
uv run obveri doctor \
  --registry "<absolute-local-registry>" \
  --state-dir "<absolute-local-state-directory>" \
  --receipt-dir "<absolute-local-receipt-directory>"
```

`doctor` is read-only: it probes the active Obveri launchers and the supplied local paths without creating those paths. Exit `2` or any `BLOCK` check stops the run; preserve the report rather than falling back to an unverified launcher.

The Windows broker repeats this readiness policy internally on every lifecycle `start` using its actual registry, state and receipt paths. Callers cannot bypass the gate with a supplied report. `READINESS_BLOCKED` means no preflight, process preparation or lease registration occurred. On a completed successful start, preserve the returned `readiness` object with the request response: it binds the lease/candidate to `broker-start-readiness-v1`, observation time, sanitized counts and the report digest. The object intentionally omits raw checks and paths; the digest is not a substitute for separately preserving an authorized doctor report when audit reconstruction is required.

Use `uv run obveri-broker --help` only when an explicitly requested lifecycle test is in scope. The doctor probes broker help but does not start a broker or grant lifecycle authority. Do not guess flags from this runbook if installed help differs.

## Step 2 — Freeze the candidate

For a clean checkout, hash a canonical statement containing the full commit revision. For dirty development, freeze a deterministic snapshot that includes every tracked change, untracked input and generated input that can affect the result, then calculate SHA-256.

Record the recipe and digest. A hash of `git diff` alone is not exact candidate proof when untracked or generated inputs exist.

## Step 3 — Run preflight before edits

```bash
uv run obveri --registry "<absolute-local-registry>" preflight \
  --project "<absolute-project>" \
  --worktree "<absolute-worktree>" \
  --candidate "<64-character-sha256>"
```

Add every intended persistent local port with `--port`. Capture JSON and exit status.

- exit `0` with `allowed: true`: admission only;
- exit `2` or `allowed: false`: preserve blockers and stop;
- exit `1`: diagnosis failed; do not reinterpret as clear.

Never kill or adopt an unknown listener.

## Step 4 — Implement in one lane

- edit only the assigned worktree;
- use tests-first for changed contracts;
- keep credentials out of argv, docs, manifests and logs;
- rerun preflight when worktree, candidate, ports or evidence storage changes;
- do not run broker lifecycle merely to claim dogfood coverage.

## Step 5 — Verify

Run focused tests, then the complete supported suite. Freeze the final candidate and obtain independent review against that same snapshot. Test and review output are external evidence; current Obveri does not attest them.

Use the repository-owned candidate hasher from the repository root. It enumerates tracked and non-ignored untracked paths with `git ls-files`, records each direct regular file as `F`, and records a tracked deletion as `M` instead of silently dropping it. The digest encodes raw path length + path bytes + one-byte kind + content length + content bytes in sorted path order:

```bash
uv run python scripts/hash_candidate.py
```

Run it only in a quiescent worktree. The command exits `2` if the path set, file type or observed file fingerprint changes while it reads the candidate. This is race detection, not an atomic filesystem snapshot or Obveri attestation. Record the command with the digest; any tracked or included untracked byte or presence change invalidates the candidate and requires verification/review against a new digest.

## Step 6 — Lifecycle and closeout, only if authorized

If the test used a broker-owned command, reconcile request IDs and run supported status/closeout operations against exact authority. Verify process containment, descendants, declared ports, registry bindings and cleanup receipt.

If no broker-owned process was started, state that lifecycle closeout was not exercised. A successful preflight is not a closeout test.

Preserve `REQUEST_INDETERMINATE`, `CLEANUP_BLOCKED`, `MISMATCH` and `UNREACHABLE`. Never retry blindly or report cleanup complete from process exit alone.

## Evidence report

Record:

- repository/worktree and baseline revision;
- candidate recipe and final SHA-256;
- temporary local registry path;
- preflight JSON and exit status;
- tests and independent review result;
- whether broker lifecycle was exercised;
- closeout evidence or explicit unexercised status;
- residual risks and next permitted action.

This report demonstrates dogfood of the exercised scope only. It does not prove the complete 0 → 100 flow is automatically enforced.
