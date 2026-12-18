# Windows Golden Path Alpha — operator and verification guide

**Version:** 0.2.0a2<br>
**Platform:** Windows 10/11 or Windows Server 2016+, Python 3.11+
**Scope:** Low-risk local commands only

## Outcome

The alpha turns the Phase 1A fenced registry into a usable narrow lifecycle path:

```text
client
  → trusted-user shared-key Windows Named Pipe
  → singleton/idempotent broker
  → broker-generated readiness admission
  → preflight
  → suspended process with atomic private Job Object membership
  → durable control + fenced STARTING lease
  → resume + ACTIVE
  → status heartbeat
  → candidate-bound closeout
  → empty-Job accounting + point-in-time PID/port absence evidence
  → content-addressed cleanup receipt
```

It deliberately does not attempt to be a general scheduler, deployment controller, shell, secret injector, test runner, POSIX supervisor or production authority.

## Shipped contracts

### Broker and IPC

- Exactly one broker owns a state directory through an OS file lock.
- Each broker start creates a fresh epoch.
- IPC uses native overlapped Windows Named Pipes with a protected current-user/System DACL and `PIPE_REJECT_REMOTE_CLIENTS`. The server validates the connected client's effective token through pipe-bound impersonation; the client checks the reported server process token, subject to a residual PID-reuse race that the subsequent server HMAC proof mitigates. The HMAC-SHA256 mutual challenge binds the fixed credential role and fresh nonces; the server independently applies its configured `broker.request` credential capability gate before dispatch.
- The key is encrypted at rest with purpose-bound Windows DPAPI.
- Messages are canonical JSON bytes, never pickle, and are limited to 64 KiB.
- Connect, accept, authentication, read, write and shutdown waits are bounded/cancellable. Wrong keys, unauthorized roles/capabilities, wrong SIDs, silent/partial clients, duplicate-key JSON and oversized messages never dispatch an action.

### Durable idempotency

- Mutating actions and durable `status` calls journal request IDs before effects as `PENDING` and finalize them as `COMPLETED`.
- Same ID + same payload replays the exact stored response for those journaled actions; same ID + different payload is rejected.
- The wrapper-internal, read-only `probe` is the sole deliberate exception: it re-executes to return fresh evidence without creating a journal or in-memory replay entry, but it rejects any request ID already reserved by a journaled action.
- A journaled request left `PENDING` by a crash or uncertain persistence returns `REQUEST_INDETERMINATE`; the broker does not guess or repeat the effect.

### Start saga

- The action contract accepts only `risk_class: "low"`.
- `argv` is an argument vector; shell strings and caller-supplied environment variables are not accepted.
- The executable must be absolute and the working directory must resolve inside the declared worktree.
- Before preflight or process preparation, the broker generates a fresh read-only readiness report for its actual registry, state and receipt paths. Package, platform, and the `obveri` plus `obveri-broker` launcher checks are required. A blocker, malformed/inconsistent report, missing required check or probe failure returns `READINESS_BLOCKED`; caller-supplied readiness is not accepted.
- A successful start response includes `readiness` evidence bound to the lease ID and candidate digest: policy version, observation time, sanitized status counts and the SHA-256 digest of the complete report. Completed request journaling durably replays that response. Raw doctor checks, output and paths are not copied into response evidence.
- Preflight runs before spawn.
- Windows creates the process suspended with atomic membership in a private kill-on-close Job Object through `PROC_THREAD_ATTRIBUTE_JOB_LIST`. The broker persists encrypted control plus a fenced `STARTING` lease before resume, then transitions to `ACTIVE`. Lease insertion rechecks unresolved candidate/worktree/declared-port conflicts under the registry write lock, including across separate broker state directories that share that registry database. Separate registries do not coordinate admission. Workload code cannot execute before durable intent, and there is no post-creation Job-assignment window.
- Ownership tokens are random 32-byte values. The registry stores only a generation-bound verifier; broker state stores only DPAPI ciphertext.
- Registration/transition failure compensates by terminating the owned Job. Unknown processes are never killed.

### Status and recovery

- `status` verifies lease generation, token, PID, process start time and Job containment identity.
- An exact live match records a heartbeat observation. An exact naturally exited process moves to `DRAINING` so closeout can still verify cleanup and issue a receipt.
- Job loss or broker exit kills broker-owned processes by Job close.
- Orderly broker shutdown snapshots Job membership, terminates the Job, proves zero active processes and waits for every observed descendant PID to disappear before releasing handles. A cleanup error is recorded without replacing an already-active context-manager body exception.
- A successor never silently adopts a process. Missing startup/active/cleanup resources become terminal `MISSING`; repeated terminal observations are recorded without invalid self-transitions. A surviving identity without the original containment authority is quarantined when the lifecycle permits it, otherwise the mismatch is recorded without an invalid transition.
- Windows process liveness is decided from the process handle's signal state. Exit code `259` remains a valid exit code and is not by itself treated as `STILL_ACTIVE`.

### Closeout and receipt

- Closeout requires the exact lease candidate digest and broker containment authority. A retained Job tombstone is sufficient after a natural exit or prior termination attempt.
- The lease enters `DRAINING` before termination.
- `CLOSED` is committed only after Job termination, zero active processes from Windows Job accounting and point-in-time root-PID/declared-port absence are observed.
- Failure to prove cleanup becomes `CLEANUP_BLOCKED` and retains encrypted authority state plus a Job tombstone. Repeating closeout retries cleanup idempotently.
- A canonical SHA-256-addressed receipt binds candidate digest, command digest, fence generation, runtime identity, lifecycle timestamps, empty-Job accounting, separately timestamped point-in-time root-PID/port snapshots and audit/observation digests.
- Receipt finalization commits a durable `RELEASE_PENDING` control tombstone with the content-addressed receipt reference before checked native-handle release. Release failure retains runtime ownership; tombstone-removal failure reopens and verifies canonical receipt bytes, content-addressed filename, SHA-256 digest, lease identity and the exact tombstone digest/path. A Windows deny-write/delete-sharing handle binds those verified bytes across native release and tombstone retirement before completing removal idempotently. Terminal status and repeated closeout remain available from the registry and verified receipt after live control is gone.
- The receipt attests lifecycle cleanup only; it is not a test, artifact or deployment attestation.

## Operator workflow

Install the editable package or wheel, then start one broker:

```bash
obveri-broker serve \
  --registry C:/Users/me/AppData/Local/obveri/resources.db \
  --state-dir C:/Users/me/AppData/Local/obveri/broker
```

Calls use a strict JSON object. Inline JSON or `@path/to/payload.json` is accepted:

```bash
obveri-broker call \
  --state-dir C:/Users/me/AppData/Local/obveri/broker \
  --request-id req-start-001 \
  --action start \
  --payload-json @start.json
```

Example `start.json`:

```json
{
  "lease_id": "lease-preview-001",
  "project_path": "C:/work/app",
  "worktree_path": "C:/work/app",
  "owner_actor_id": "agent:local",
  "owner_session_id": "session:001",
  "candidate_digest": "<64 lowercase hex characters>",
  "argv": ["C:/Python311/python.exe", "-m", "http.server", "8080"],
  "cwd": "C:/work/app",
  "declared_ports": [8080],
  "risk_class": "low"
}
```

Status and closeout payloads are:

```json
{"lease_id":"lease-preview-001"}
```

```json
{"lease_id":"lease-preview-001","candidate_digest":"<same 64-char digest>"}
```

Use those payloads with distinct request IDs:

```bash
obveri-broker call --state-dir C:/Users/me/AppData/Local/obveri/broker \
  --request-id req-status-001 --action status \
  --payload-json '{"lease_id":"lease-preview-001"}'

obveri-broker call --state-dir C:/Users/me/AppData/Local/obveri/broker \
  --request-id req-close-001 --action closeout \
  --payload-json @closeout.json
```

Receipts are stored below `<state-dir>/receipts/`. Stop `serve` with <kbd>Ctrl</kbd>+<kbd>C</kbd>; closing the broker Job handles terminates still-owned processes. Reuse a request ID only when retrying the exact same operation and payload. A completed error is replayed too, so after `CLEANUP_BLOCKED` correct the observation/port issue and retry `closeout` with a new request ID. `REQUEST_INDETERMINATE` is fail-closed: inspect the lease/runtime rather than blindly repeating `start`.

Safe caller-facing codes include `INVALID_PAYLOAD`, `READINESS_BLOCKED`, `PREFLIGHT_BLOCKED`, `START_FAILED`, `START_COMPENSATION_INCOMPLETE`, `AUTHORITY_UNAVAILABLE`, `AUTHORITY_MISMATCH`, `CANDIDATE_MISMATCH`, `CONTAINMENT_UNAVAILABLE`, `IDENTITY_MISMATCH`, `INVALID_STATE`, `CLEANUP_BLOCKED`, `EVIDENCE_BLOCKED` and `INTERNAL_ERROR`.

## Acceptance gates

- Unit/integration suite passes on Windows.
- Blocked, malformed or unavailable readiness evidence reaches neither preflight nor process preparation.
- Real parent + child process are both terminated by one Job close.
- Registry-write fault after spawn leaves no process, lease or control record.
- Wrong candidate cannot terminate a process.
- Termination proof failure produces `CLEANUP_BLOCKED`, not `CLOSED`.
- Status after a terminated `CLEANUP_BLOCKED` attempt records `EXITED` without an invalid state transition.
- Receipt finalization fails closed unless Windows Job accounting reports zero active processes.
- Broker restart produces `MISSING` after kill-on-close, never implicit adoption.
- Real Named Pipe dogfood completes `start → status → closeout` and emits a verified receipt.
- Full source manifest is frozen with SHA-256 after review.

## Explicit limitations / next gates

1. Same-user clients are not mutually authorized yet. Possession of the DPAPI-protected per-user credential grants the alpha broker authority; payload actor/session labels are metadata.
2. There is no TTL, renewal daemon, adoption or token rotation.
3. The broker does not pre-bind requested network sockets; it verifies preflight and closeout ports but cannot eliminate every application bind race.
4. Broker children receive an allowlisted environment and do not inherit arbitrary broker secrets. Shell strings are rejected. Arbitrary absolute executables remain possible, so `risk_class="low"` is not production-effect enforcement.
5. No POSIX lifecycle service, Docker/systemd/Kubernetes adapters or remote execution.
6. Receipts are local tamper-evident hashes, not externally signed attestations.
7. Direct filesystem/database writers and a fully compromised same-user account remain outside the trust boundary.
8. Native pipe security authorizes the current Windows user and System, then binds one local-operator role to the DPAPI-protected broker credential. It does not isolate mutually hostile processes that already run as the same authorized account or provide separately revocable per-agent credentials.
9. Creation-time Job membership uses `PROC_THREAD_ATTRIBUTE_JOB_LIST` and therefore requires Windows 10 or Windows Server 2016 and later. Unsupported hosts must fail closed; on-device evidence across the declared Windows matrix is still required before strong crash-containment claims.
10. Receipt export and registry `CLOSED` are not committed in one database transaction; closeout success requires both, but schema-backed atomic receipt acceptance remains future work.
