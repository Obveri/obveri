# Obveri Resource Continuity Architecture

**Status:** Architecture approved — Phase 0 released; Phase 1A implementation authorized<br>
**Approved by:** Boss Piao, 2026-11-09; operational registry schema v2 migration approved 2026-11-10<br>
**Scope:** Background work ownership, resource leases, reconciliation, handoff, cleanup, and artifact-bound evidence
**Working name:** Obveri Resource Continuity Plane (RCP)

> **Implementation boundary:** This document defines the approved target architecture across later phases. The current Windows Golden Path alpha implements a narrow broker path for low-risk local commands: same-user credential-authenticated Named Pipe IPC, singleton/epoch, idempotent requests, suspended Job Object launch, fenced start/status/closeout, verified PID/port cleanup and lifecycle receipts. It does not yet implement OS-principal role authorization, TTL/adoption, POSIX containment, external-manager adapters, artifact/test attestation or production effects. The query-only `list`, `inspect` and `preflight` library/CLI surface remains available.

**Principle:** A process, port, worktree, container, browser, test run, or remote job is not trusted merely because an agent remembers starting it. It must carry durable evidence of owner, intent, candidate artifact, lifecycle, and cleanup.

**Terminology boundary:** In this RFC, “proof” means a verifiable evidence bundle about digest-identified subjects under a declared policy. It is not mathematical proof of correctness. Local content-addressed receipts and hash chains are tamper-evident, not immutable against a machine administrator unless externally signed or anchored.

---

## 1. Executive decision

Obveri should not compete with systemd, Docker, Kubernetes, CI runners, or workflow engines as another process manager. It should become the provider-neutral **proof and policy plane above them**.

Its distinctive contract is:

> Every consequential agent action carries an approved intent, a fenced owner, an exact candidate/artifact identity, observable runtime resources, bounded lifetime, test/evidence lineage, and a verifiable closeout receipt.

The system may delegate execution to Hermes, a local shell, Docker, systemd, Kubernetes, CI, or a cloud job runner. Obveri decides whether the resulting evidence is current and safe enough to continue, review, accept, or deploy.

### Product claim we may make after verification

- Provider-neutral resource ownership and evidence binding.
- Fail-closed continuation when owner, candidate, or live resource identity is ambiguous.
- Targeted test evidence that remains explicit about focused/domain/full confidence.
- Background work that is visible, leased, adoptable, and auditable across agent sessions.

### Claims we must not make

- “No orphan process can ever exist.” Processes can be launched outside Obveri.
- “Exactly once execution.” External systems may not support idempotency.
- “Zero bugs” or “safe deployment by default.” Obveri reports evidence and residual risk.
- “First test-impact system.” Datadog, Develocity, SeaLights, Nx, Jest, Vitest, and Bazel already cover parts of selection.
- “Replacement for Kubernetes/systemd/Temporal.” Obveri integrates with them.

---

## 2. Problem statement

The incident that motivates this design had the following chain:

1. An agent opened a loopback server in the background to inspect a 503 response.
2. The server continued for roughly eight and a half hours.
3. It served a stale build from an older worktree/commit.
4. A later context believed the process belonged to somebody else without verifying session records.
5. The agent could not stop the process through its tool and offered a force-kill command to the user.
6. Later work risked continuing from a different worktree while the stale server still occupied the runtime context.

This is not solved by “remember the PID next time.” PID alone is reusable, child processes can survive, commands may contain secrets, and memory compression is not ownership proof.

---

## 3. Design goals

1. **Continuity:** A successor can prove what is still running and whether it may adopt it.
2. **Fencing:** A stale owner cannot mutate or stop a resource after ownership transfers.
3. **Artifact binding:** Runtime work and evidence identify the exact candidate they used.
4. **Bounded lifetime:** Long-lived local resources expire unless explicitly renewed or retained.
5. **Safe cleanup:** Only exact, owned resources may be stopped automatically.
6. **Fail-closed ambiguity:** Unknown owner, PID reuse, stale artifact, corrupted registry, or conflicting port blocks affected operations.
7. **Cross-provider portability:** The contract does not depend on Hermes, Claude, Codex, or one process manager.
8. **Progressive assurance:** Local shell, CI, container, and remote execution can implement increasing capability levels.
9. **Privacy:** Store command/environment digests and redacted display values, never secrets by default.
10. **Human clarity:** The Cockpit answers what is running, why, for which artifact, who owns it, when it expires, and what blocks closeout.

---

## 4. Non-goals for v1

- General-purpose distributed workflow scheduling.
- Cloud multi-tenant control plane.
- Production service management.
- Arbitrary remote process termination.
- Replacing CI, container orchestration, test runners, or observability vendors.
- Secret vault implementation.
- Guaranteeing correctness of work launched outside registered adapters.

Production services are **observe-only** in v1. Obveri may ingest their identity and deployment evidence, but it must not stop/restart production automatically. This policy applies to effects, not caller labels or resource type: generic local commands capable of using production credentials/endpoints (`kubectl`, cloud/database CLIs, deployment scripts, mutating HTTP clients, and equivalents) are denied unless a separately approved production-mutation capability classifies the exact command, credentials, target and operation. Unknown target environment is production-risk and fails closed.

---

## 5. Architecture overview

```text
Approved Intent / TOR / Policy
              │
              ▼
      Obveri Control Plane
  ┌───────────────────────────────┐
  │ Resource Broker               │
  │ Lease + Fencing Engine        │
  │ Reconciler / Watchdog         │
  │ Policy + Risk Engine          │
  │ Artifact / Evidence Binder    │
  │ Closeout Barrier              │
  └───────────────────────────────┘
       │         │          │
       ▼         ▼          ▼
  Local OS    Containers   CI/Remote adapters
  process     Docker/K8s   GitHub/other runners
  groups
       │         │          │
       └─────────┴──────────┘
                 │ observations
                 ▼
  SQLite Operational Registry + Hash-Chained Audit
                 │ finalized receipts
                 ▼
   Immutable Content-Addressed Evidence Artifacts
                 │
                 ▼
          Evidence Cockpit
```

### Separation of truth

| Layer | Purpose | Authority |
|---|---|---|
| Approved contract | What may happen and required evidence | Owner-approved immutable hash |
| Operational registry | Current lease, heartbeat, fence, observation | SQLite transaction/CAS |
| Runtime adapter | What the OS/container/runner currently reports | Live observation, never memory |
| Finalized receipt | What happened to exact artifact/resource | Content-addressed signed/hash-bound JSON |
| Query projection | Search, filters, dashboard summaries | Rebuildable; never acceptance authority alone |

SQLite is authoritative for live local lease transitions. Finalized content-addressed receipts are authoritative for completed evidence within their declared trust level. A mutable dashboard cache is never sufficient for acceptance.

### 5.1 Deployment topology: one local broker, many clients

The local control plane requires a **long-lived per-user Resource Broker**. A short-lived CLI cannot safely hold a Windows Job Object handle after it exits, cannot reliably reap children, and cannot serialize concurrent agents.

Recommended topology:

- One broker per OS user and machine, installed outside disposable project worktrees.
- Windows local IPC through a user-restricted Named Pipe with an explicit security descriptor and network access denied; POSIX through a user-restricted Unix Domain Socket.
- CLI, Evidence Cockpit, Hermes adapter, and agents are clients; they never write the resource database directly.
- The broker is the single mutation writer, owns containment handles, performs CAS/fencing, and emits audit events.
- Read-only queries may use broker IPC or a safe projection; clients do not bypass policy.
- Each broker start creates a random `broker_epoch`. All live observations include it.
- Broker idle shutdown is allowed only when no active leases/containment handles remain.

### Authenticated IPC and broker singleton

Same-user clients are mutually untrusted. The broker derives caller OS principal, session, integrity/elevation state and connection locality from the IPC transport; payload `actor_id` is audit metadata only. Every mutation is authorized against broker-owned role/policy data whose approval digest is loaded from a protected source, not accepted merely because the caller supplied it.

On Windows the pipe must use `PIPE_REJECT_REMOTE_CLIENTS`, first-instance semantics, an explicit owner-SID/SYSTEM-only DACL and client token verification/impersonation. Anonymous, Network, cross-user and unapproved elevated clients are rejected. POSIX sockets require owner-only directory/socket permissions and peer-credential verification where available.

Before opening the registry, the broker acquires a per-machine/per-user-principal singleton lock and CAS-binds the durable broker epoch to it. Failure to prove exclusive singleton ownership or trusted pipe/socket-server identity blocks all service; a second broker cannot reconcile or clean as a peer. Human recovery authority uses a separately authenticated broker-owned role/capability, not ordinary client labels or lease tokens.

Broker crash policy:

- For ephemeral local resources configured fail-safe, Windows Job Object `KILL_ON_JOB_CLOSE` terminates the owned tree when the broker handle closes.
- For resources delegated to a native manager (Docker/systemd/CI), the native resource may survive; leases become `SUSPECT` until reconciliation.
- POSIX process groups may survive a broker crash; successor broker reconciles exact start time/process group before adoption or cleanup.
- A new broker epoch invalidates unverified in-memory control capabilities but not durable lease history.

The broker is infrastructure, not an ordinary project resource. Its own health is exposed in the Cockpit and must be healthy before spawn, cleanup, closeout, or deploy gates.

### 5.2 Two independent liveness signals

Do not conflate resource health with owner continuity:

1. **Owner heartbeat:** proves the controlling session still accepts responsibility.
2. **Resource observation/heartbeat:** proves the process/job is alive and reports expected identity/health.

A healthy process with a missing owner becomes `ORPHANED`. A live owner with a dead process becomes `MISSING/FAILED`. Neither signal substitutes for the other.

### 5.3 Resource dependency graph

Resources form a DAG, not a flat PID list. Example:

```text
worktree snapshot
   └─ built artifact
       └─ preview server :8799
           └─ browser QA context
               └─ screenshots/network trace
```

- Child activation requires current parent identity.
- Parent drift marks dependent evidence stale.
- Cleanup occurs in reverse topological order.
- Shared resources have one controlling lease plus read-only dependent registrations.
- Cycles are invalid.

---

## 6. Canonical entities

### 6.1 Execution Context

Identifies why work exists:

- `project_id`
- `task_id`
- `run_id`
- `owner_actor_id`
- `owner_session_id`
- `host_id`
- `policy_id`
- `contract_manifest_sha256`
- `candidate_identity`
- `created_at`

### 6.2 Candidate Identity

Preferred when Git exists:

- repository canonical path/URL
- worktree canonical path
- branch label (display only)
- base revision
- HEAD revision
- dirty diff digest
- complete artifact digest

Git-less fallback:

- canonical project path
- deterministic project-tree SHA-256
- optional source snapshot digest
- explicit `assurance_level: snapshot_only`

A branch name is never identity. Two builds from the same branch may be different artifacts.

Every evidence-producing server adapter declares a served-artifact proof method. Acceptable examples are an immutable output-tree digest, a manifest digest returned by a broker-authenticated endpoint, or a broker-owned immutable snapshot. Commit, cwd, PID and command digest alone do not prove which bytes are served. If output files, caches or runtime transformation remain mutable/unverifiable, the server is observe-only and its responses cannot satisfy review, acceptance or deploy evidence.

### 6.3 Resource Lease

- random `lease_id`
- monotonically increasing `fence_generation`
- hash of private ownership token
- resource type and adapter
- lifecycle state
- execution context reference
- candidate identity reference
- requested command digest and redacted display
- PID/container/job identity observation
- process-tree containment identity
- declared and observed ports
- start/heartbeat/expiry timestamps
- TTL and grace policy
- cleanup policy
- expected outputs/artifacts
- risk classification
- previous owner/adoption chain

### 6.4 Runtime Observation

A point-in-time adapter report:

- observer identity and adapter version
- host/boot identity
- process/container/job identity
- PID plus creation/start time
- executable path/hash where permitted
- parent/process-group/job-object identity
- command digest
- listening addresses/ports
- canonical working directory
- liveness/result/exit code
- observed output artifact digests
- observation timestamp

### 6.5 Resource Receipt

Finalized content-addressed evidence (tamper-evident locally; independently attested only when signed/anchored):

- lease ID and final fence generation
- initial and final candidate identities
- owner/adoption history
- relevant observations and digests
- exit status
- cleanup result
- port-release/process-tree verification
- outputs and evidence digests
- residual risk
- previous receipt hash when chained

---

## 7. State machine

```text
REQUESTED
    │ policy approved + durable intent
    ▼
PREPARING ──────────────► ABANDONED
    │ gated spawn + exact identity commit
    ▼
STARTING ───────────────► START_FAILED
    │ authenticated readiness + gate release
    ▼
ACTIVE ◄──────────────► RENEWED
  │  │  │
  │  │  ├─ owner loss / heartbeat lapse ─► SUSPECT
  │  │  │                                  │ reconcile
  │  │  │                    ┌─────────────┴─────────────┐
  │  │  │                    ▼                           ▼
  │  │  │                 ACTIVE                     ORPHANED
  │  │  │                                                │
  │  │  │                              ┌─────────────────┼──────────────┐
  │  │  │                              ▼                 ▼              ▼
  │  │  │                      ADOPTING → ACTIVE     QUARANTINED    lease EXPIRED
  │  │  │                                                │              │
  │  │  └─ success/failure ──────────────────────► DRAINING ◄────────────┘
  │  │                                              │
  │  └─ explicit stop ──────────────────────────────┤
  │                                                 ▼
  └────────────────────────────────────────────── CLEANING
                                                    │ verify
                                      ┌─────────────┴─────────────┐
                                      ▼                           ▼
                                   CLOSED                  CLEANUP_BLOCKED
```

### State invariants

1. Only one fence generation controls a lease at a time.
2. Every ownership mutation is a transaction with an audit event.
3. `ACTIVE` requires a recent exact runtime observation and authenticated readiness after the bootstrap gate is released.
4. Adoption transitions through `ADOPTING`, increments the fence generation, rotates the lease/token and requires positive process acknowledgement; the old token can no longer renew, stop, or close.
5. `CLOSED` requires terminal runtime state or exact cleanup verification.
6. `ORPHANED` is not equivalent to dead; it means ownership continuity is lost.
7. `EXPIRED` is a derived lease condition that revokes authority; it is not proof the process or descendants are dead.
8. `QUARANTINED` resources may be observed but not automatically killed.
9. Closeout and deploy are blocked by unresolved resources in their affected scope.
10. Unknown resources block only the colliding repo/worktree/port/risk scope unless policy escalates globally.
11. A stale build can never become current merely because its branch name matches.

---

## 8. Fencing and ownership

### Why fencing is required

A lease with only an expiry is unsafe. A paused old agent may wake after a successor adopts the resource. Both may believe they are owner.

Every controlling action must carry:

```text
lease_id + fence_generation + ownership_token
```

The registry performs a transaction/CAS:

```text
WHERE lease_id = ? AND fence_generation = ? AND token_hash = ?
```

Adoption atomically increments `fence_generation` and replaces the token hash. Old owners are fenced even if they retain an old token.

Fencing is effective only at sinks that enforce it. Every mutating effector under Obveri control—artifact publication, mutable alias update, worktree mutation and any future deployment controller—must accept `(resource_key, resource_generation, fence_generation, operation_id)` and reject a generation below the highest committed value. A sink that cannot enforce fencing is best-effort/observe-only and cannot receive an unattended deploy grant. Deployment is out of scope for v1 production control; any future grant must be short-lived, single-use, target-specific and bound to the exact contract, candidate and artifact digests.

### Identity is not authentication

Human-readable actor labels are audit metadata. Local v1 authenticates control with unprinted random tokens scoped to one lease. Enterprise adapters may add OS identity, CI identity, or signed attestations later.

Tokens must never appear in:

- Cockpit payloads
- logs
- receipts
- URLs
- command history when avoidable

Only token hashes are persisted.

### Control authorities

There are three distinct authorities:

- **Lease owner:** may renew, voluntarily stop, transfer, or release its current fenced lease.
- **Broker policy authority:** may clean an exact contained resource after expiry when the approved policy explicitly permits it. This does not require a missing agent's plaintext token.
- **Human recovery authority:** may authorize association, quarantine release, or manual cleanup when ownership cannot be proven automatically.

The broker must never use policy authority to control unknown or production resources. Every policy cleanup records the policy digest and exact identity evidence.

### Idempotency and retries

Every mutating IPC request carries a unique `request_id` and expected fence generation. The broker stores the result so a retry returns the original outcome instead of repeating spawn, stop, adoption, or cleanup. A request ID reused with different content is rejected.

---

## 9. Atomic spawn protocol

OS process creation and database commit cannot be a single portable transaction. Use a durable intent plus an execution gate so the workload cannot create externally visible effects before identity registration:

1. Validate contract, owner, worktree, candidate, risk policy, port availability, and conflicting leases.
2. Persist a `PREPARING` intent with private token hash, fresh resource generation, fence generation, operation ID and requested reservations.
3. Broker creates containment, logs, worktree lock and—where supported—binds the exact socket before starting the workload.
4. Spawn the child behind a private bootstrap gate so it cannot perform workload effects yet:
   - Windows: create suspended with handle inheritance disabled by default; assign to a newly created broker-owned Job Object before the first workload instruction; prohibit and verify breakaway/silent-breakaway; keep Job/process handles private, non-inherited and non-duplicable to clients; then resume only into the bootstrap wrapper. Unsupported nested-job conditions or inability to verify no-breakaway containment fail closed.
   - Linux/POSIX: start a broker wrapper in the containment/session; the wrapper blocks on a private pipe before `exec` (Linux should prefer cgroup v2 + pidfd where available).
   - Container/CI: use adapter-native prepare/start semantics and idempotency identity where available.
5. Observe PID + creation time + executable/command/working-directory digest + containment identity and complete a nonce-authenticated bootstrap handshake.
6. CAS `PREPARING` to `STARTING` with exact observation. Only after commit does the broker release the bootstrap gate or hand off a pre-bound socket.
7. Authenticated readiness bound to generation, fence and candidate transitions `STARTING` to `ACTIVE`.
8. If spawn succeeds but identity persistence fails, the gated child remains unable to serve work and containment cleanup records `START_FAILED`/`CLEANUP_BLOCKED`.
9. A lost response is retried with the same operation ID; it never allocates another generation blindly.

Never launch first and “write down the PID later.”

---

## 10. PID reuse and process identity

A raw PID is insufficient. Exact local identity requires the strongest available tuple:

```text
(host_id, boot_id, pid, process_start_time, executable_identity,
 command_digest, working_directory, containment_id)
```

If the adapter cannot verify enough fields, automatic destructive actions are disabled and the resource is observe-only/quarantined.

Child processes are controlled through containment, not by recursively guessing parent relationships after the fact.

---

## 11. Time and expiry semantics

Wall clocks can jump. TTL is not, by itself, proof a process is safe to kill.

- In-process renewals use monotonic time where available; persisted monotonic deadlines are valid only for the same host boot ID and are discarded after reboot.
- Persisted timestamps use UTC for audit.
- In future multi-host mode, only the coordination authority's clock decides distributed expiry; clients never submit their own `now`.
- Reconciler uses expiry plus grace plus a fresh runtime observation.
- Automatic stop requires exact ownership identity and policy authorization.
- Unknown resources are never killed only because they appear old.
- Clock anomaly emits a warning and widens the grace period/fails closed.

Recommended defaults:

| Resource | Default policy |
|---|---|
| Bounded build/test | Remain owned until exit; cleanup immediately after receipt |
| Local dev/preview server | 60-minute TTL, renewable, graceful stop then verified force stop |
| Browser automation | 30-minute TTL, close owned browser context only |
| Temporary tunnel | Disabled by default; explicit approval and short TTL |
| Local disposable DB/container | 60-minute TTL plus data-loss warning |
| Production service | Observe-only; no automatic stop |
| Unknown process | Quarantine; never automatic stop |

Exact TTL values remain project policy, not protocol constants.

---

## 12. Reconciliation algorithm

Run reconciliation before resume, claim, build, test, review, deploy, closeout, and worktree cleanup.

For each nonterminal lease:

1. Load lease under transaction and note fence generation.
2. Query adapter using host/resource identity.
3. Compare host boot ID, process start time, command digest, working directory, containment, ports, and candidate identity.
4. Classify:
   - `MATCH`: renew/continue.
   - `EXITED`: capture result and drain.
   - `MISSING`: mark lost; do not invent success.
   - `MISMATCH`: PID reused or identity drift; quarantine.
   - `UNREACHABLE`: host/adapter unavailable; block affected scope.
5. CAS transition only if fence generation is unchanged.
6. Emit hash-chained audit event.

Also scan declared collision surfaces:

- listening ports
- repository/worktree paths
- configured temp/database paths
- container names/networks
- external tunnel identities

An OS process with no matching lease becomes an `UNKNOWN OBSERVATION`, not an owned resource.

---

## 13. Adoption and handoff

A successor may adopt only when:

- the predecessor explicitly transfers or policy marks it orphaned;
- exact runtime identity still matches;
- contract and candidate/artifact identity match the intended continuation;
- successor is authorized for the task and resource risk;
- CAS increments the fence generation and issues a new private token.

If candidate identity differs, the successor may observe or stop the old resource under policy, but it may not claim the old evidence as current.

Handoff receipt includes:

- outgoing owner
- incoming owner
- old/new fence generation
- current resource observation digest
- candidate identity
- unfinished outputs
- cleanup responsibility and expiry

---

## 14. Stop and cleanup protocol

1. Reconcile exact identity.
2. Verify current token/fence and policy.
3. Request graceful shutdown through adapter.
4. Wait bounded grace period while observing.
5. If still alive and policy allows, terminate contained tree—not arbitrary PID descendants.
6. Verify process/container/job is gone.
7. Verify declared ports are released.
8. Verify no protected/shared path is about to be deleted.
9. Detach shared `node_modules` junction/symlink before worktree cleanup.
10. Remove temporary secrets according to receipt without printing their values.
11. Emit finalized content-addressed cleanup receipt.

If the tool lacks permission, state becomes `CLEANUP_BLOCKED`. It must not claim success. A user command may be proposed only with exact identity evidence and explicit warning.

---

## 15. Worktree and artifact safety

Before any worktree deletion or package install:

- reconcile active leases using the worktree;
- block if a live process/build/test/browser references it;
- detect symlink/junction/reparse points;
- on Windows, open path-sensitive objects without following reparse points, record volume serial + `FILE_ID_INFO`, resolve final path by handle and revalidate immediately before mutation;
- block cleanup on path/file-ID drift, case/normalization ambiguity, reparse swap or volume change;
- detach shared dependency links before deletion/install;
- compare candidate identity against tested/reviewed/deploy identity;
- preserve evidence and receipts outside the disposable worktree.

A clean Git worktree does not prove the running server uses its current files. Runtime/build artifact identity must be observed separately.

---

## 16. Storage model

### Operational store

The target broker posture uses SQLite with WAL, foreign keys, an explicit busy timeout, and explicit transactions for:

- leases
- fence generations/token hashes
- observations
- transitions/audit events
- adoption records
- cleanup status
- adapter capabilities

Corruption or unavailable storage blocks controlling operations. It never falls back to an empty registry.

SQLite is single-host authority only and must live on a local filesystem. Do not place it on NFS, SMB, a synced folder, or another shared network filesystem. Multi-host arbitration requires a separate transactional/consensus-backed authority with linearizable compare-and-swap; independent host registries never elect a winner by timestamp.

> **Phase 1A enforcement status:** Windows rejects UNC paths, mapped remote drives and reparse-point paths. POSIX currently rejects `//` network-style paths but does not inspect mount filesystem types; AC-RCP-019 therefore remains unfulfilled on POSIX, and operators must not treat a POSIX registry as authoritative until its local mount has been verified outside Obveri.

The target broker/state/receipt directories use owner-SID/SYSTEM-only ACLs (owner-only permissions on POSIX). Target SQLite connections use `foreign_keys=ON`, `trusted_schema=OFF`, WAL, an explicit busy timeout and a declared durability mode (`synchronous=FULL` by default for controlling mutations). The current Phase 1A library explicitly sets `foreign_keys=ON` and `synchronous=FULL`; it does not yet set `journal_mode`, `trusted_schema` or the connection timeout explicitly, so WAL and `trusted_schema=OFF` are not current implementation claims. Compatibility between `trusted_schema=OFF` and the connection-local `obveri_write_authorized()` trigger guards must be proven before that target setting is enabled. Backups use SQLite's WAL-consistent backup API, never raw file copying while live. Destructive action may begin only after durable intent/idempotency commit; audit/result commit failure, disk-full, I/O error or rollback/truncation suspicion moves the scope to recovery-blocked and prevents further mutation. A protected audit-head checkpoint is maintained outside the database; external signing/anchoring is required before claiming resistance to a malicious machine administrator.

### Audit integrity

Each lease has a hash chain:

```text
event_digest = SHA256(canonical_event + previous_event_digest)
```

Finalized events/receipts are exported as canonical content-addressed JSON and included in the Evidence Index. The SQLite query projection may be rebuilt from accepted receipts plus explicit recovery records, but live in-flight state requires OS reconciliation after recovery.

### Recovery from registry loss

1. Block spawn/deploy/cleanup.
2. Restore last durable database backup/snapshot if available.
3. Import finalized content-addressed receipts.
4. Scan live adapters and create unknown observations.
5. Require human recovery records to associate or quarantine live resources.
6. Resume only after lease/OS consistency checks pass.

Never infer ownership solely from command text, process name, port, or conversational memory.

---

## 17. Adapter capability contract

Adapters declare capabilities rather than pretending parity:

| Capability | Meaning |
|---|---|
| observe | Query live identity/status |
| spawn | Start a resource |
| contain | Own a process tree/job |
| heartbeat | Report liveness/progress |
| graceful_stop | Request normal shutdown |
| force_stop | Terminate exact owned containment |
| ports | Observe listening interfaces/ports |
| artifacts | Report output digests |
| adopt | Transfer control safely |
| remote_attestation | Sign/report remote observations |

Adapters execute across the broker trust boundary. They must be installed outside project/worktree-controlled paths and loaded only from a broker-owned allowlist that binds adapter binary, configuration and contract-version digests. Project configuration may select an approved adapter but cannot supply executable adapter/plugin code. Adapter digests and declared capabilities appear in every observation/receipt; mismatch disables the adapter and blocks its controlling operations.

Assurance levels:

1. **Observe-only:** Visibility, no destructive control.
2. **Tracked:** Spawn/observe with identity, limited cleanup.
3. **Contained:** Process-tree containment and fencing.
4. **Attested:** Remote/CI identity and signed evidence.

UI must show capability level and residual limitations.

---

## 18. Integrate, do not rebuild

| Existing system | Obveri integration |
|---|---|
| Hermes background process | Import process session ID and completion/stop evidence |
| systemd/supervisord | Track unit identity/version; let manager handle lifecycle |
| Docker/Compose | Track container/image/config digests and labels |
| Kubernetes | Track namespace/workload/Pod UID/image digest; observe-only initially |
| CI runners | Bind run/job ID, commit/artifact digest, reports and attestation |
| Temporal/Dagster/Airflow | Bind workflow/run/task identity and outputs |
| Datadog/SeaLights/Develocity | Ingest test-impact selection and coverage evidence |
| Nx/Jest/Vitest/Bazel | Ingest deterministic affected-test selection |
| SLSA/in-toto | Export compatible provenance direction rather than invent supply-chain vocabulary |

Obveri owns policy, continuity, evidence binding, and acceptance—not execution mechanics already handled by those systems.

---

## 19. CLI contract proposal

```text
obveri resource preflight --project <path>
obveri resource start --project <path> --task <id> --type server --ttl 60m -- <command>
obveri resource heartbeat --lease <id> --token-stdin
obveri resource list --project <path>
obveri resource inspect --lease <id>
obveri resource reconcile --project <path>
obveri resource adopt --lease <id> --actor <id> --token-stdin
obveri resource stop --lease <id> --token-stdin
obveri resource retain --lease <id> --until <time> --reason <text>
obveri resource closeout --project <path>
```

Private ownership tokens should be passed through stdin/file descriptor or host secret channel, not command arguments.

### Local IPC envelope

Every request/response uses a versioned envelope:

```json
{
  "protocol_version": "1",
  "request_id": "uuid",
  "operation": "resource.start",
  "actor_id": "untrusted audit label; authorization comes from OS principal",
  "lease_id": null,
  "expected_fence_generation": null,
  "policy_digest": "sha256",
  "payload": {}
}
```

The response returns `request_id`, broker epoch, result state, evidence references and a structured error. Raw exceptions and secrets never cross into user-facing responses. Request `policy_digest` is only a claimed lookup key; the broker resolves it against its protected approved-policy store and rejects absent, stale or unauthorized digests.

IPC enforces bounded message size, parse depth, request rate, concurrent operations and per-project/resource quotas. Idempotency-result cache, logs, observations and database growth have explicit retention/compaction limits that preserve terminal receipts and audit continuity. Quota exhaustion fails the requesting scope without evicting another owner's live control state.

Ownership/recovery tokens use cryptographically secure random generation with at least 256 bits of entropy, explicit scope and expiry. Plaintext tokens remain only in protected process memory or owner-only secret channels/files, are rotated on adoption/recovery, and are securely removed on terminal closeout where the platform permits. Token file/pipe ACL or deletion failure is recorded and blocks a high-assurance closeout claim.

### Error taxonomy

| Error | Meaning | Caller response |
|---|---|---|
| `CONFLICT` | Active lease/port/worktree collision | Reconcile; do not retry blindly |
| `FENCED` | Stale owner generation/token | Stop acting; refresh ownership |
| `POLICY_DENIED` | Risk policy forbids operation | Request explicit approval/change policy |
| `IDENTITY_MISMATCH` | PID/candidate/runtime differs | Quarantine affected scope |
| `ADAPTER_UNAVAILABLE` | Runtime cannot be observed | Block affected operation |
| `REGISTRY_UNAVAILABLE` | Durable state cannot be trusted | Block all controlling mutations |
| `CLEANUP_BLOCKED` | Exact cleanup did not complete | Escalate with evidence |
| `STALE_EVIDENCE` | Artifact/contract/resource lineage changed | Re-run/re-review exact candidate |

Retry is safe only for the same `request_id` and content or for an explicitly retryable read/observation error.

---

## 20. Cockpit design

### Primary questions

1. What is running now?
2. Why was it started?
3. Who currently controls it?
4. Which task, worktree, candidate and artifact does it belong to?
5. Is its heartbeat current?
6. When will it expire?
7. Can it be safely adopted or stopped?
8. What blocks test, review, closeout, or deploy?

### Views

- Active resources
- Orphaned/unknown resources
- Port and worktree collisions
- Adoption/handoff history
- Cleanup-blocked resources
- Resource-to-test/evidence lineage
- Candidate mismatch alerts
- Expiry timeline

### Language rules

- `Focused tests passed` is not `System verified`.
- `Process observed` is not `Process owned`.
- `Stop requested` is not `Stopped`.
- `PID absent` is not `Cleanup complete` without scope checks.
- `Branch matches` is not `Artifact matches`.
- Unknown is displayed as unknown, never green.

Tokens, full environment values and unredacted commands never enter dashboard payloads.

---

## 21. Security and threat model

### Explicit trust boundaries

1. Mutually untrusted same-user clients/agents ↔ broker IPC.
2. Cockpit/browser ↔ broker/query projection.
3. Broker ↔ protected approval/policy and human-recovery authority.
4. Broker ↔ SQLite, receipt/audit-head store, backup and filesystem.
5. Broker ↔ allowlisted adapter code/configuration.
6. Adapter ↔ OS process/Job Object/network observations.
7. Project/worktree-controlled files ↔ stable broker installation and configuration.
8. Local execution ↔ production credentials, endpoints and external mutating sinks.
9. Ordinary user ↔ elevated/admin/SYSTEM integrity levels.

Crossing a boundary never inherits trust from a caller-supplied label. Authentication, authorization, subject digest and capability are revalidated at the receiving side.

| Threat | Default control |
|---|---|
| Stale server serves old build | Candidate/artifact binding and preflight collision block |
| PID reuse kills unrelated process | Start time + containment + fence; mismatch quarantines |
| Old agent wakes after adoption | Fence generation invalidates old token |
| Context compression loses owner | Durable lease registry; memory is non-authoritative |
| Process opens non-loopback interface | Policy violation; block/stop exact owned resource |
| Command/env leaks secrets | Store digest/redacted display; no environment dump |
| Registry tampering | File permissions, DB integrity checks, hash-chained audit, fail closed |
| Port collision | Pre-spawn port reconciliation |
| Child survives parent | Job Object/process group/container containment |
| Worktree cleanup traverses shared junction | reparse/symlink detection and detach barrier |
| Unknown process auto-killed | Forbidden; quarantine and operator decision |
| Remote host lies/unreachable | Capability downgrade; require attestation or block affected scope |
| Clock jump expires valid lease | Fresh observation + grace; no kill from wall clock alone |
| Cleanup command fails | `CLEANUP_BLOCKED`; no completion claim |
| Production service accidentally stopped | Production resources observe-only by effect; unknown target denied |
| Same-user client forges actor/policy | Derive OS principal; broker-owned role/policy authorization |
| Pipe squatting or dual broker | First-instance pipe + per-principal singleton + CAS-bound epoch |
| Windows child escapes before Job assignment | Suspended launch; verified assignment/no-breakaway before first instruction |
| Generic CLI mutates production | Effect classification; production-capable/unknown target denied without separate capability |
| Served bytes drift from claimed candidate | Declared served-artifact proof; unverifiable server observe-only |
| Reparse/path swap redirects cleanup | Handle-based volume/file identity and pre-mutation revalidation |
| Extra listener or DNS-rebinding exposure | Continuous listener reconciliation + Host/Origin/auth policy |
| Audit rollback/disk-full hides action | Durable intent before effect; protected audit head; recovery-blocked on write failure |
| Project-controlled adapter gains broker authority | Stable install + broker-owned digest allowlist; no executable adapter from worktree |

Port observation alone is not reservation or ownership. The preferred local adapter binds the exact address family, interface, transport and port with exclusive semantics and passes/inherits the socket where supported. If a framework requires close-then-bind, startup is explicitly lower assurance: bind failure terminates that generation and retries safely; an unknown listener is never killed.

After activation the broker continuously reconciles every listener owned by the contained tree, including IPv4, IPv6 dual-stack and Windows HTTP.sys registrations where observable. Undeclared listeners are policy violations. Preview HTTP servers must enforce an approved Host/Origin policy or broker-issued request authentication to reduce hostile-origin and DNS-rebinding risk. If an adapter cannot enumerate ownership or enforce endpoint policy, network assurance is downgraded and high-risk evidence fails closed.

Containment guarantees are platform-specific. Windows Job Objects and Linux cgroup v2/pidfd can provide strong evidence when configured correctly. A POSIX process group is a fallback, not proof against daemonization or deliberate escape; macOS must declare weaker cleanup assurance or delegate to launchd where appropriate. High-risk work fails closed when complete containment cannot be demonstrated.

---

## 22. Failure and recovery answers

### What if the agent crashes immediately after spawn?
The lease remains `STARTING`; reconciler finds the contained process. It either activates an exact match as orphaned/adoptable or cleans it under policy. It never disappears from accounting.

### What if the process exits before registration completes?
The starter records terminal observation and `START_FAILED`/completed result. Registration failure triggers compensation.

### What if the session disappears but process remains healthy?
Heartbeat lapses → `SUSPECT` → fresh reconcile → `ORPHANED`. A successor may adopt through CAS, or policy may expire/clean it.

### What if PID is reused?
Host boot ID/start time/executable/command/containment mismatch causes quarantine. No automatic kill.

### What if the port is open but no lease exists?
Create unknown observation, block colliding operations, and request reconciliation. Never guess owner.

### What if the registry says active but OS reports nothing?
Mark `MISSING/LOST`; do not claim success. Capture available exit/output evidence or require recovery.

### What if a user intentionally wants a server kept overnight?
Explicit `retain` with named owner, reason, bounded expiry, loopback/network policy and cleanup responsibility. Indefinite retention is not default.

### What if a tool cannot stop it?
Mark cleanup blocked, preserve exact identity evidence, and request authorized operator action. Verify afterward before closing.

### What if the project has no Git repository?
Use deterministic snapshot/artifact digest and label assurance `snapshot_only`. High-assurance release policy may require Git or an immutable source snapshot.

### What if several agents only need to observe the same server?
One controlling owner lease; any number of read-only observer registrations. Observers cannot renew, adopt, or stop it.

### What if the machine reboots?
Boot ID changes. Old PID identities cannot match. Reconcile leases as lost/terminal, then verify ports/worktrees before reuse.

### What if the database is corrupt?
Block new control actions and deploy, restore snapshot/receipts, scan OS, require explicit recovery. Never initialize an empty registry silently.

### What if a production service already has Kubernetes/systemd ownership?
Register an observe-only external resource that points to native manager identity. Obveri does not become a second controller.

---

## 23. Representative usage patterns

### A. Local preview server
Agent starts a UI preview bound to loopback. Obveri binds port, worktree and candidate SHA, gives it a one-hour renewable lease, and closes it after browser QA.

### B. Forty-minute full test run
The test process is a bounded resource. A successor sees progress and exact candidate identity instead of launching another run. Completion receipt binds JUnit reports and artifact SHA.

### C. Test-impact repair loop
A full suite reports one failure. After a code change, Obveri recomputes impacted tests, runs focused/domain groups, marks the old full run stale, then requires one final full run on the release candidate.

### D. Multi-agent worktrees
Each implementer owns one worktree and writer lease. Servers/builds started there inherit that scope. Conflicting port/worktree resources block a second owner.

### E. Browser QA
Browser context, driver and preview server are separate resources under one run. Closeout requires all contexts closed and the port released.

### F. Disposable database/container
A local Postgres/Redis container is tracked by image/config digest and TTL. Data-loss cleanup requires explicit policy; production resources remain observe-only.

### G. Documentation preview
A lightweight docs server uses a light policy and short TTL. It cannot block unrelated domains after exact scope reconciliation.

### H. Remote CI run
Obveri binds CI job ID, commit/artifact digest, selected tests, report digest and runner identity. It does not try to manage the runner PID.

### I. GPU/ML training
A long job has explicit cost/resource policy, checkpoints, heartbeat and retention. Success means verified checkpoint/output receipt, not merely a surviving process.

### J. Data migration rehearsal
A sandbox migration binds schema snapshot, disposable database, command digest and rollback evidence. Real schema/prod action remains a separate human gate.

### K. External tunnel
Disabled by default. If approved, record endpoint, bind policy, authentication evidence, expiry and exact owner. Automatic cleanup is mandatory.

### L. Scheduled agent/cron work
Track scheduler job ID and each execution run separately. Recurring ownership does not make every execution automatically trusted.

### M. Mobile simulator/device automation
Track simulator/device session, app build digest, port/bridge and cleanup. Physical-device identity may be observe-only when containment is unavailable.

### N. Production incident observation
Ingest logs, deployment identity and health checks as evidence. No automatic restart, rollback or mutation without explicit production authority.

---

## 24. Performance and scale

- Registry queries are indexed by project, state, owner, host, worktree, port and expiry.
- Heartbeats are coalesced; audit every meaningful transition, not every noisy progress tick.
- Resource observations are retained by policy, with finalized content-addressed receipts.
- Cockpit uses server-side filtering and cursor pagination.
- Test registry remains a separate indexed store designed for tens of thousands of tests.
- Resource count is expected to be much smaller than test execution count; do not merge both into one unbounded JSON document.

---

## 25. Executable architecture acceptance criteria

Implementation may start only when these criteria are approved and converted into tests:

- **AC-RCP-001 Atomic visibility:** the workload cannot create externally visible effects before durable intent, exact process identity and containment are committed; failure before activation leaves a gated child that is cleaned or recorded `CLEANUP_BLOCKED`.
- **AC-RCP-002 Fencing:** after adoption increments generation, every mutation using the old generation/token is rejected.
- **AC-RCP-003 PID reuse:** same PID with different boot/start/containment identity cannot be stopped as the old lease.
- **AC-RCP-004 Owner/resource split:** healthy resource + absent owner becomes orphaned; healthy owner + absent resource becomes failed/missing.
- **AC-RCP-005 Candidate binding:** a server/test/receipt from candidate A cannot satisfy review or deploy for candidate B.
- **AC-RCP-006 Unknown safety:** an unregistered colliding process is quarantined and never killed automatically.
- **AC-RCP-007 Broker crash:** broker restart creates a new epoch and reconciles every nonterminal lease before accepting control operations.
- **AC-RCP-008 Containment:** cleanup leaves no owned child process and verifies declared ports are released.
- **AC-RCP-009 Worktree safety:** deletion/install is blocked while an active resource references the worktree; shared junctions/reparse points are detached safely.
- **AC-RCP-010 Idempotency:** retrying the same mutation request does not duplicate spawn, adoption, stop or receipt.
- **AC-RCP-011 Registry corruption:** parse/integrity failure blocks controlling actions and cannot silently initialize empty state.
- **AC-RCP-012 Secret hygiene:** ownership tokens and raw sensitive environment values do not appear in registry, logs, receipts, URLs or Cockpit payloads.
- **AC-RCP-013 Network safety:** local preview/server defaults to loopback; non-loopback bind requires approved policy.
- **AC-RCP-014 Production safety:** production effects are observe-only/denied unless a separately approved exact capability exists; local-process labeling cannot bypass this rule.
- **AC-RCP-015 Resource DAG:** parent drift invalidates dependent evidence and cleanup executes in reverse dependency order.
- **AC-RCP-016 Git-less honesty:** snapshot-only identity is labeled lower assurance and cannot masquerade as revision-bound evidence.
- **AC-RCP-017 Closeout:** every blocking resource is closed, explicitly transferred with expiry, or reported cleanup-blocked; no unresolved resource is hidden.
- **AC-RCP-018 Cross-platform contract:** Windows and POSIX adapters produce the same canonical lease/receipt semantics while declaring capability differences.
- **AC-RCP-019 Local authority:** startup rejects an operational SQLite database on a shared/network filesystem; multi-host mode cannot use timestamp arbitration between local registries.
- **AC-RCP-020 Port ownership:** pre-bound socket identity is verified when supported; degraded close-then-bind startup cannot claim reserved-port assurance or kill a conflicting unknown listener.
- **AC-RCP-021 Boot-safe time:** persisted monotonic deadlines from a previous boot never renew or extend a lease.
- **AC-RCP-022 Evidence terminology:** an unsigned local hash chain is reported as tamper-evident, never immutable or independently attested.
- **AC-RCP-023 Sink fencing:** a stale generation cannot publish/update a mutable artifact reference or receive an unattended deploy grant; non-fenceable sinks are explicitly best-effort/observe-only.
- **AC-RCP-024 Authenticated IPC:** forged payload actor/policy fields, cross-user, remote, anonymous and unauthorized elevated clients cannot mutate state.
- **AC-RCP-025 Broker singleton:** pipe squatting and a second broker fail before registry/control access; only the lock/CAS-bound epoch can serve.
- **AC-RCP-026 Windows launch containment:** the child executes no workload instruction before suspended launch, private Job assignment and verified no-breakaway policy; nested-job/handle-inheritance failures block spawn.
- **AC-RCP-027 Production-effect classification:** generic local commands with production-capable or unknown targets are denied without a separate exact production capability.
- **AC-RCP-028 Served-artifact binding:** output/cache/file drift invalidates runtime evidence; cwd/commit/command alone never prove served bytes.
- **AC-RCP-029 Handle-based path safety:** reparse/path/volume/file-ID swap between validation and cleanup blocks mutation.
- **AC-RCP-030 Listener policy:** undeclared IPv4, IPv6 dual-stack or HTTP.sys listeners are detected; missing Host/Origin/auth protection downgrades or blocks preview evidence.
- **AC-RCP-031 Durable audit failure:** disk-full, result-write failure, audit truncation/rollback or inconsistent backup enters recovery-blocked before further mutation.
- **AC-RCP-032 Adapter trust:** unapproved or digest-mismatched executable adapter/configuration cannot load or supply controlling evidence.
- **AC-RCP-033 Resource abuse:** oversized/deep IPC, request floods, quota exhaustion and unbounded cache/log growth are rejected without corrupting or evicting another owner's live control state.

### Required failure-injection tests

- Crash before intent, after intent/before spawn, after gated spawn/before identity commit, after identity commit/before gate release, after activation/before response, during adoption, and during cleanup.
- Concurrent agents claim/adopt/stop the same lease.
- PID reuse, port reuse, machine reboot/boot-ID change, wall-clock jump, broker restart and database busy/corruption.
- Child process escapes attempted containment.
- Worktree path moves, artifact changes, branch name remains same, and generated build changes.
- Tool permission denied during graceful and forced cleanup.
- Duplicate IPC request, altered duplicate request, stale fence and stale policy digest.
- Forged `actor_id`/policy digest, remote/cross-user/elevated pipe client, pipe pre-creation and concurrent second broker.
- Windows inherited/duplicated Job handle, breakaway/silent-breakaway, unsupported nested job and child escape before assignment.
- Generic production-capable CLI with unknown/mislabeled target and credentials.
- Served-output/cache mutation after activation and manifest/candidate mismatch.
- Windows junction/reparse/file-ID/volume swap between validation and cleanup.
- Undeclared IPv4/IPv6 dual-stack/HTTP.sys listener plus hostile Host/Origin/DNS-rebinding request.
- Disk-full before intent/result commit, WAL backup interruption, audit-head rollback/truncation and receipt replacement.
- Unapproved/digest-drifted adapter and project-supplied executable plugin.
- Oversized/deep IPC, request flood, token expiry/rotation failure and quota/cache/log exhaustion.

---

## 26. Implementation boundaries and phases

### Phase 0 — Contract proof

- Versioned resource schema
- SQLite registry and transitions
- Local observe/reconcile
- CLI list/inspect/preflight
- No automatic kill

### Phase 1 — Safe local ownership

- Spawn saga
- Ownership token + fencing
- POSIX process group and Windows Job Object adapters
- TTL/heartbeat/adoption
- Graceful/verified cleanup
- Cockpit visibility

### Phase 2 — Evidence binding

- Resource receipts bound to task/candidate/test run
- Closeout/deploy barriers
- Worktree/port collision gates
- Browser/test/build examples

### Phase 3 — External adapters

- Hermes background process
- Docker/Compose
- CI run adapter
- systemd/Kubernetes observe-only

### Phase 4 — Attested multi-host

- Host enrollment and signed observations
- External CAS/coordinator
- Remote adoption policy

Do not begin Phase 4 before local dogfood proves value.

---

## 27. Architecture decisions with proposed defaults

| Question | Proposed answer | Why |
|---|---|---|
| Umbrella name | Obveri only | Separates product trust promise from old execution-only name |
| Is Resource Continuity optional? | Required for any background process used as evidence; advisory for unrelated user processes | Prevents silent stale work without controlling the whole machine |
| Auto-kill expired owned server? | Yes only at `contained` capability with exact identity and policy; otherwise quarantine | Safety without PID guessing |
| Auto-kill unknown process? | Never | Ownership cannot be proven |
| Default network bind | Loopback only | Prevents accidental exposure |
| Default dev server TTL | 60 minutes, project-configurable | Bounded but practical |
| Default production behavior | Observe-only | Avoids unsafe second controller |
| Git required? | No for basic use; high assurance requires Git or immutable snapshot | Keeps portability while labeling confidence honestly |
| Storage | Local-filesystem SQLite live registry + hash-chained audit + content-addressed receipts | Transactions for liveness; tamper-evident evidence locally, signed/anchored attestation later |
| First platform | Windows behavior first because incident/environment; contract and tests cross-platform | Solves real problem while avoiding Windows-only schema |
| First integration | Generic local process adapter, then Hermes adapter | Provider-neutral core with immediate dogfood |
| Secrets | Digest/redact; never persist raw environment | Minimize exposure |
| User approval | Architecture approval now; implementation in TDD slices afterward | Matches skill’s own architecture gate |

---

## 28. Owner-confirmed material decisions

Boss Piao approved all five defaults on 2026-11-09, authorizing TDD Phase 0 only:

1. Use **Obveri** as the only product identity. The later hard-cut decision intentionally provides no identity fallback.
2. Allow automatic cleanup of **exact, contained, expired local resources**; unknown and production resources remain untouched.
3. Adopt **60-minute default TTL** for local preview/dev servers, configurable per project.
4. Build **Windows-first local execution** while keeping schema/adapters cross-platform.
5. Start with **generic shell + Hermes integration**, postponing Docker/CI/Kubernetes adapters until dogfood.

Any future change to these decisions must update this RFC and invalidate downstream implementation evidence where affected.

---

## 29. Standards and platform references

The architecture uses these sources as compatibility anchors, not as claims that Obveri replaces them:

- [Microsoft: Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) — process-group management, child association, termination, accounting, and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` semantics.
- [Microsoft: Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) — ACL/security descriptor on both client and server ends.
- [Microsoft: Named Pipes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes) — local-only deployments should deny network access or use local RPC.
- [systemd documentation](https://www.freedesktop.org/software/systemd/man/latest/systemd.html) — native service lifecycle, dependency transactions, cgroup-based process tracking, and scope units for foreign processes.
- [Docker: Image Digests](https://docs.docker.com/dhi/explore/security-concepts/digests/) — content identity by immutable SHA-256 digest rather than mutable tag.
- [Kubernetes Pod API](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) and [image status examples](https://kubernetes.io/docs/concepts/storage/volumes/#image) — native object/container/image identities for adapters.
- [SLSA Build Provenance](https://slsa.dev/spec/v1.2/build-provenance) — build definition, resolved dependencies, run details, invocation ID and byproducts.
- [in-toto Statement v1](https://in-toto.io/Statement/v1) — subject artifacts matched by digest and extensible predicates.

Local SHA-256 hash chains provide tamper evidence, not signer authenticity against a malicious machine administrator. Signed attestations and protected keys belong to the later attested multi-host phase.

---

## 30. Architecture acceptance checklist

- [x] Product boundary avoids rebuilding process managers and workflow engines.
- [x] State machine defines every terminal, orphan, adoption and cleanup state.
- [x] Fencing prevents stale owners after handoff.
- [x] PID reuse and child-process survival are addressed.
- [x] Spawn/register failure has compensation semantics.
- [x] Unknown resources are quarantined, never guessed or killed blindly.
- [x] Git-less projects have an explicit lower assurance label.
- [x] Registry corruption and machine reboot recovery fail closed.
- [x] Secrets are excluded from commands, dashboard and receipts.
- [x] Worktree, port, artifact, test and deploy identity are linked.
- [x] Production resources are observe-only by effect; unknown targets fail closed.
- [x] Examples cover local, multi-agent, CI, container, browser, data and long-running work.
- [x] Boss confirmed all five material defaults before TDD implementation.
