<div align="center">
  <img src="assets/brand/obveri-cover.jpg" alt="Obveri — Observe. Verify. Proceed." width="100%">

  <p><strong>Building a provider-neutral proof and policy plane for consequential agent work.</strong></p>

  <p>
    <a href="#60-second-quick-start">Quick start</a> ·
    <a href="#connect-via-mcp-claude-code--cursor--codex--antigravity">MCP server</a> ·
    <a href="#the-pain-local-agent-work-outlives-the-chat">Pain points</a> ·
    <a href="#platform-support-and-cross-platform-commitment">Platforms</a> ·
    <a href="#what-obveri-can-do">Capabilities</a> ·
    <a href="#how-it-works">How it works</a> ·
    <a href="#evidence-cockpit">UI</a> ·
    <a href="#system-roadmap">Roadmap</a>
  </p>
</div>

> **Status — Windows Golden Path trusted-user alpha:** The released Phase 1A registry remains available. This candidate adds one local broker per caller-selected state directory, DPAPI-protected shared-key authentication over a Windows Named Pipe, idempotent request journaling, suspended launch into a private Job Object, fenced lease registration before resume, read-only adaptive liveness probes with durable status evidence on terminal or anomalous findings, explicit `LOST` control evidence when restart recovery proves the broker no longer owns a live Job handle, retryable verified closeout and content-addressed cleanup receipts. Native regression coverage includes a Node workload that launches a headless Chrome process tree and requires verified descendant cleanup before completion. Direct-console and ConPTY Ctrl+C paths are exercised separately; the ConPTY regression requires exit 130, one interrupted terminal event, verified descendant cleanup, declared-port release and no traceback or assertion leakage, while MSYS PTY remains a separate interactive evidence path. The lifecycle slice currently supports Windows only; macOS and Linux are required product platforms but need native broker implementations and on-device verification before they can be called supported. `risk_class="low"` is caller-declared metadata, not policy enforcement, so this transport must not receive production credentials or deployment authority. TTL, adoption, OS-principal roles and artifact/test execution receipts remain out of scope.

> **Website status — production-ready static artifact, not deployed:** The repository-root English [`index.html`](index.html) and localized Thai [`website/th/index.html`](website/th/index.html) explain user-visible outcomes before the deeper evidence model while retaining the invite-only Windows Alpha boundary. `scripts/build_website.py` assembles only reviewed source files into an allowlisted `dist/site-<full-commit>` artifact for Static Cloudflare Pages; it does not recursively copy the repository. The artifact includes reciprocal language links, local CSS/JavaScript, canonical/social metadata, discovery and error pages, and fail-closed browser/edge headers. Its evidence console is explicitly illustrative, and its invitation CTA remains a non-submitting preview until a separately reviewed invite channel is connected. `obveri.com` is registered, but this repository does not claim that DNS, hosting, public package distribution or a release has been activated. Build, preview, deployment gates and rollback are documented in [`docs/WEBSITE_OPERATIONS.md`](docs/WEBSITE_OPERATIONS.md).

# Obveri

**Observe. Verify. Proceed.** · [obveri.com](https://obveri.com)

Obveri is the sole product, Python package, CLI, storage, cryptographic, Named Pipe, schema, receipt, and skill identity. The identity transition is an intentional breaking reset; see the [hard-cut decision](docs/OBVERI_IDENTITY_HARD_CUT.md).

Obveri is being built to help agents and automation answer a deceptively hard question:

> **Is the process, port, worktree and evidence in front of me still owned by the current work—and is it safe to continue?**

The registry primitives record why an integrated resource exists, which caller-supplied candidate digest it belongs to, which generation-bound token can mutate it, what the operating system observes, and what evidence supports the next decision. The Windows alpha adds broker-owned lifecycle control for a deliberately narrow local-command path. Actor/session labels remain caller-supplied metadata; the transport authenticates possession of a same-user DPAPI-protected broker key, not an independently authorized human or agent role.

Obveri does **not** replace systemd, Docker, Kubernetes, CI, workflow engines or the operating system. Those systems execute work. The target product is a provider-neutral **evidence, ownership and policy layer** above them; this alpha uses a Windows Job Object only for broker-launched local processes.

---

## 60-Second Quick Start

Obveri is a **zero-dependency Python 3.11+ package** (`MIT`). Try it from a reviewed checkout in four commands:

```bash
# 1. Check local environment readiness (read-only, creates nothing)
uv run obveri doctor --format table

# 2. Initialize a local SQLite registry (or omit --registry to use the OS-local path)
export OBVERI_REGISTRY="$PWD/.obveri/resources.db"
uv run obveri init --format table

# 3. Check whether a project/port scope is clear (auto-hashes the Git worktree)
uv run obveri preflight --project . --port 3000 --format table

# 4. List active & blocking leases in a readable table (omit --format for JSON)
uv run obveri list --format table

# 5. Launch the live Black Box Cockpit UI on localhost (EN / ไทย, read-only & preflight)
uv run obveri ui
```

On Windows, run a direct `.exe` inside a broker-owned Job Object with verified descendant cleanup and a SHA-256 cleanup receipt:

```bash
uv run obveri run --port 8080 -- python.exe -m http.server 8080
```

### Connect via MCP (Claude Code · Cursor · Codex · Antigravity)

Obveri ships a **zero-dependency MCP server over stdio** (`obveri mcp`) exposing read-only diagnostics, Git worktree candidate hashing, lease inspection, and admission preflight—without exposing unauthenticated process termination.

Print a ready-to-paste client config snippet:

```bash
obveri mcp --print-config
```

```json
{
  "mcpServers": {
    "obveri": {
      "command": "obveri",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed to your coding agent:
- `obveri_doctor` — read-only environment & local path readiness check
- `obveri_candidate_digest` — deterministic SHA-256 digest of a Git worktree
- `obveri_list` — list durable leases and blocking counts (fails closed if registry is uninitialized unless `allow_init: true`)
- `obveri_inspect` — inspect one lease, its observations, and its hash-chained audit trail
- `obveri_preflight` — admission preflight (`ALLOW`/`BLOCK` + blocker codes, with automatic worktree hashing)

---

## The pain: local agent work outlives the chat

An agent starts a preview server, test worker or browser. The conversation ends, but the process does not. A later agent finds the port occupied and has no reliable answer to basic questions:

- Who started this?
- Which project and worktree does it belong to?
- Is it serving the code I am reviewing, or an older build?
- Is this PID still the same process?
- Can I stop it without killing somebody else's work?
- If the parent exited, did its children and ports actually go away?

The usual clues are weak. A PID can be reused. A branch name does not identify exact bytes. A process label can be copied. Conversation history can disappear. Killing whatever owns a port may fix the immediate symptom while destroying unrelated work.

Obveri replaces that guesswork with a durable contract:

```text
approved intent
  + exact candidate identity
  + fenced owner
  + live OS observation
  + lifecycle state
  + tamper-evident audit
  = evidence for ALLOW, BLOCK or QUARANTINE
```

It is deliberately conservative. If Obveri cannot prove enough to act safely, it blocks or quarantines the affected scope instead of inventing a clean state.

---

## Who has this problem?

| Person or system | What they are doing | What can go wrong without Obveri |
|---|---|---|
| AI coding agent | Starts a dev server, worker, browser or local test process | The session ends and leaves processes or ports behind |
| Successor agent | Continues work after a handoff, provider switch or context loss | It sees a PID or listener but cannot prove who owns it or which code it runs |
| Developer with several worktrees | Runs multiple branches or candidates on one machine | A stale worktree serves an old build on the expected port |
| Agent orchestrator | Coordinates several agents at once | A stale agent mutates or closes a resource after ownership has moved |
| Operator or reviewer | Checks what is running and whether cleanup completed | A parent exits while descendants or listeners remain alive |
| CI or workflow integration | Needs evidence tied to the exact subject under review | Evidence from candidate A is mistakenly accepted for candidate B; artifact/test attestation is still a target capability, not a current claim |

## What can it tell you today?

For an integrated resource, Obveri records or observes:

| Question | Evidence available now |
|---|---|
| Who claims this work? | Caller-supplied actor and session labels plus possession of the current ownership token |
| What are they running? | A SHA-256 digest of the caller-supplied command, plus the exact project path, worktree path and declared ports. The command itself is intentionally not persisted or printed because it may contain secrets. |
| Which code does it belong to? | A caller-supplied candidate SHA-256, compared consistently across admission and closeout |
| Is it still the same process? | Host, boot, PID, start time, executable evidence and containment identity where available |
| What state is it in? | Durable lifecycle state, generation, observations and audit events |
| Is it safe to mutate? | Expected state, fence generation and ownership-token verification in one transaction |
| Did cleanup really finish? | Broker-owned containment accounting plus point-in-time root-PID and port observations |

"Who" currently means the actor/session identity claimed by a caller that possesses broker and lease credentials. The trusted-user alpha does not yet derive an independently authenticated agent role from the operating-system principal. That distinction matters when mutually hostile agents share one OS account.

---

## Use cases told through the failure they prevent

### The right port is serving the wrong build

A developer edits worktree B and opens the usual preview URL. The page loads, so everybody assumes it is the new build. In reality, an old server from worktree A still owns the port.

Obveri compares project, worktree, candidate digest and declared ports before admitting new work. An unresolved lease for candidate A blocks candidate B even when both have the same branch name. The result explains the conflicting scope rather than silently reusing the old server.

### An unknown process owns the port you need

A new task requests port `8799`, but a listener is already there. A blind cleanup script would find the PID and kill it.

Obveri reports `UNKNOWN_PORT_LISTENER` and blocks only the colliding scope. It does not kill the process because a port and PID are not enough to establish authority. Broker-owned resources can be closed through their exact containment; unknown resources remain untouched.

### The chat ended, but the work did not

An agent starts a server and then loses its context. The next session should not have to reconstruct ownership from terminal history.

The durable registry keeps the lease, candidate, worktree, owner metadata, lifecycle state, observations and audit history. A successor can classify the live resource as `MATCH`, `MISSING`, `MISMATCH` or `UNREACHABLE` instead of trusting a remembered PID. Authenticated owner adoption is not implemented yet, so continuity evidence does not silently grant control.

### Windows reused the PID

An old note says PID `1234` is the preview server. That process has exited, and Windows has assigned `1234` to something else. Killing by PID would target the wrong program.

Obveri treats PID as one part of identity. It also compares host, boot, process start time and executable evidence. Broker-launched Windows work adds a private Job Object held by the broker. Identity drift becomes `MISMATCH` or quarantine, not an automatic kill.

### The parent exited, but its children survived

Dev servers, test runners and browser tools often start workers, watchers or browser processes. Reporting success after the parent disappears leaves memory, ports and background work behind.

The Windows Golden Path closes the broker-owned Job, waits for active process accounting to reach zero, checks the root PID and declared ports, and only then commits `CLOSED`. If observation or handle release fails, the lease remains `CLEANUP_BLOCKED` with authority retained for a retry.

### A stale agent wakes up after a handoff

Agent A starts work, ownership moves forward, and Agent A later resumes with an old view of the world. Without fencing, both agents can mutate the same lifecycle.

Every owned mutation supplies the lease ID, expected source state, fence generation and private ownership token. The registry verifies them atomically. Stale authority receives a fenced rejection and cannot change the lease.

### A request may have run before the connection failed

A caller sends `start`, loses the connection and retries. Re-executing blindly can create two processes.

The broker journals requests as `PENDING → COMPLETED`. An exact network retry can replay the prior result. A crash-window request becomes `REQUEST_INDETERMINATE`; the broker does not guess and does not automatically run it again.

### The registry is damaged

Rebuilding a corrupt registry as an empty database would erase the only ownership record while live processes continue running.

Obveri verifies schema, foreign keys, SQLite storage types, audit history and sealed projections. If those checks fail, reads and mutations stop. It never treats corruption as proof that nothing is owned.

### The product request is promising, but the plan is still ambiguous

A planning agent can move too quickly from a short request to an implementation that is technically correct but visually or operationally wrong. Missing product outcomes, an unapproved Tech Stack, vague words such as “modern,” or absent reference images and Mockup evidence are blockers—not permission to guess.

The [Plan Readiness Question Protocol](docs/PLAN_READINESS_QUESTION_PROTOCOL.md) requires the Obveri agent workflow to inspect available evidence, maintain a question register, ask the user concise high-impact questions, offer options with trade-offs and a recommendation, and obtain human approval before implementation. For visual, game, brand, media or customer-facing work, the workflow proposes a reference board, Mockup, one-frame art target, 3D greybox or motion test when no adequate visual contract exists.

The accompanying [plan-readiness schema](schemas/plan-readiness.v1.schema.json) and [example](examples/plan_readiness.example.json) provide a durable operator contract. They are not currently parsed or enforced by the core CLI. These operator contracts ship in the source distribution and source checkout; they are intentionally not importable wheel package data.

### A complete specification is ready for a 0 → 100 build

A greenfield team has approved product outcomes, Tech Stack, experience evidence, requirements, architecture, API/data contracts, UX states and a test plan. Planning and coding agents can turn those documents into work, but several agents, worktrees, candidates and local services can collide or outlive their sessions.

Use the [Greenfield Build 0 → 100 playbook](docs/GREENFIELD_BUILD_0_TO_100.md) to define the full operator flow: interactive plan readiness, intake, specification gates, architecture, repository baseline, one write lane per worktree, resource allocation, Obveri preflight, isolated implementation, external verification, integration, release-candidate evidence and verified local closeout. The accompanying [build manifest example](examples/greenfield_build_manifest.example.json) makes the scope and forbidden effects explicit.

Obveri is the resource-continuity layer in that flow, not the planner or coding agent. Current Obveri receipts do not attest tests or artifacts and never authorize production mutation or deployment.

---

## Platform support and cross-platform commitment

Obveri is intended to work on **Windows, macOS and Linux**. That is a product requirement, not a claim that all three lifecycle runtimes are ready today.

| Capability | Windows | macOS | Linux |
|---|---:|---:|---:|
| Registry, ownership, audit and admission primitives | Included in automated CI and exercised in the current native environment | Included in automated CI; candidate-bound native acceptance pending | Included in automated CI; candidate-bound native acceptance pending |
| Read-only local process observation | Included in automated CI and exercised natively | Included in automated CI; candidate-bound native acceptance pending | Included in automated CI; Linux M1 tested natively on one host with Python 3.11/3.12/3.14 |
| Read-only local TCP/UDP port observation (IPv4/IPv6) | Included in automated CI and exercised natively | Included in automated CI; Darwin M1 tested natively on macOS 15.4.1 arm64 | Included in automated CI; candidate-bound native acceptance pending |
| Broker start/status/closeout lifecycle | Trusted-user alpha | Planned | Planned |
| Owned descendant containment | Windows Job Object alpha | Planned native process-group/service adapter | Planned process-group/cgroup/systemd adapter |
| Local authenticated transport | Named Pipe alpha | Planned Unix-domain socket | Planned Unix-domain socket |
| Release support claim | Alpha | Not yet supported | Not yet supported |

Darwin M1 port-observation evidence comes from one candidate on one machine, not a compatibility guarantee for every macOS version. It uses trusted `/usr/sbin/lsof` for owner attribution and trusted native `/usr/sbin/netstat` for an occupancy cross-check. If inventory finds a socket whose owners cannot all be attributed, admission blocks unknown ownership rather than treating the port as free. Malformed, structurally incomplete or unavailable evidence and duplicate/conflicting `lsof` owner-attribution identities fail closed. Native macOS 26 may label dual-stack sockets as IPv6 while rendering numeric IPv4 endpoints and may expose the versioned `netstat` `process:pid` inventory schema; those bounded representations are accepted without permitting hostnames, malformed addresses or unrecognized headers. Native inventory is captured as raw bytes and decoded as strict UTF-8 before validation; process labels retain raw spacing and are limited to the upstream 31-byte payload, while non-LF whitespace separators fail closed before row parsing. Multiple `netstat` rows for one endpoint may be legitimate sockets and are conservatively aggregated as occupancy, not rejected solely for repetition. These point-in-time observations do not provide containment or lifecycle assurance; macOS broker, containment and managed start/status/closeout remain planned and not supported.

Linux M1 process-observation evidence likewise comes from one candidate on one host, not a compatibility guarantee for every distribution, kernel or procfs policy. The observer reads `/proc/<pid>/stat` and the kernel-provided `/proc/<pid>/exe` link without taking control of the process. It validates the canonical PID, modern 52-field stat layout, known one-character process state and numeric fields; zombies and dead processes become missing, while malformed, inaccessible or ambiguous evidence fails closed. Native probes and the full 160-test suite passed on Python 3.11, 3.12 and 3.14. Kernels older than Linux 3.5 and invalid-UTF-8 stat records fail closed, while same-clock-tick PID reuse, non-atomic procfs reads and `execve` between samples remain documented residual limits. This is read-only observation evidence, not Linux broker, containment or lifecycle support.

A platform moves from "planned" to "supported" only after it passes the same native acceptance bar on that operating system:

1. clean install and CLI smoke test;
2. start, status and closeout lifecycle;
3. parent plus descendant containment and verified cleanup;
4. port-conflict and unknown-listener behavior;
5. crash, restart and retry recovery;
6. candidate-bound receipt integrity and tamper probes;
7. process identity behavior across exit, PID reuse and reboot boundaries.

The macOS and Linux runs must produce separate verification evidence. Mocked POSIX tests on Windows are useful during development, but they are not release proof. Linux socket observation tolerates only native ASCII-space column padding from `ss`, including the padded empty owner cell printed for a socket whose owner the observing user cannot see; that socket is reported as occupied with unknown ownership. A non-empty owner cell must match, in full, the `users:(("name",pid=N,fd=N),...)` text that `ss -p` prints: one or more comma-separated entries, each with a printable process name of at most 15 bytes that contains no double quote or closing parenthesis, a canonical decimal PID that the running kernel attests it can allocate and a canonical decimal descriptor number, with no process/descriptor pair repeated. Linux has no universal PID limit: the kernel's compiled `PID_MAX_LIMIT` depends on its word size, page size and `CONFIG_BASE_SMALL` (4194304 on a 64-bit kernel and 32768 on a 32-bit kernel, both built without `CONFIG_BASE_SMALL`), so the adapter uses no constant as the owner bound. For every inventory it reads `/proc/sys/kernel/pid_max`, which the kernel keeps within its own compiled limit and at or above which it allocates no PID, once before it starts `ss` and again as soon as `ss` returns, and it accepts an owner PID only from 1 to that value minus one and only when both reads report the same value. Each read must be one complete read of a regular file holding exactly a canonical decimal number from 301 to 4194304 and a line feed, the range the kernel source permits short of `CONFIG_BASE_SMALL` with pages above 512 KiB. The open refuses a symbolic link only as the final path component, `pid_max` (`O_NOFOLLOW`); `/proc`, `/proc/sys` and `/proc/sys/kernel` and the mounts they are reached through are trusted as an explicit assumption and are not verified component by component. If either read is missing, unreadable, malformed or outside that range, or if the two values differ in either direction, Linux port observation is unavailable, even for an empty inventory, and no port is reported as free. `kernel.pid_max` is writable while `ss` runs and cannot be read atomically with the inventory, so the two reads bracket the capture and establish no more than that: the kernel reported one value on both sides of it. A value that changed and was restored between the two reads is not detected, and a change after the second read is outside the observation, as a listener that binds after `ss` returned is. Because `kernel.pid_max` can be lowered while a process with a higher PID keeps running, a visible listener owned by such a process also makes observation unavailable until it exits or the setting is raised. The descriptor number may not exceed 2147483647; that is only the largest value of the C `int` in which `ss` holds it, a bound on what the parser reads and not a claim about the running kernel's descriptor limits. The adapter parses the whole cell and never searches it for `pid=`, so concatenated groups, extra text, unknown, misplaced, duplicate or missing fields, non-canonical numbers, unbalanced delimiters and trailing text make Linux port observation unavailable instead of attributing or clearing a port. `ss` prints process names unescaped, so a visible listener whose process name contains a double quote or a non-printable character also makes observation unavailable until it exits. Device-bound IPv6 or dual-stack wildcard listeners that `ss` renders as `*%lo:PORT` or `[::]%eth0:PORT` are outside the accepted endpoint grammar, so their presence makes Linux port observation unavailable rather than reporting any port as free. Use the [cross-platform verification runbook](docs/CROSS_PLATFORM_VERIFICATION.md) to capture comparable evidence from each machine.

GitHub Actions runs the full suite on `ubuntu-latest`, `macos-latest` and `windows-latest` with the minimum supported Python 3.11 and current Python 3.14, then builds the Obveri distribution after every matrix job succeeds. The package job installs it into a clean environment and invokes the installed `obveri` and `obveri-broker` console scripts. Lifecycle evidence and the dogfood evaluator require absolute canonical direct paths; test fixtures canonicalize hosted-runner temporary-directory aliases for both fixture roots and authoritative child paths, instead of weakening that fail-closed boundary. This automated matrix is regression evidence only: hosted-runner success does not replace the candidate-bound native acceptance evidence required before macOS or Linux can be called supported.

---

## What Obveri can do

### Implemented now

#### Durable resource registry

- Versioned Resource Lease v1 JSON contract.
- Local SQLite operational registry schema v2.
- Explicit state transitions with transactional audit events.
- Atomic v1 → v2 migration with rollback-safe concurrent openers.
- Windows UNC, mapped remote drive and reparse-path rejection.
- POSIX `//` network-style path rejection; the current implementation **does not detect remote mount types** such as NFS, SMB or synced filesystems.

#### Fenced ownership

- New leases require a private token of exactly 32 bytes at generation 1.
- Only a domain-separated SHA-256 verifier bound to lease ID and generation is persisted.
- Plaintext ownership tokens are never returned or stored by the registry.
- State-changing transitions and reconciliation use generation/token/state compare-and-swap.
- Existing v1 leases migrate into a mutation-locked state until a future authenticated recovery/adoption flow exists.

#### Observation and reconciliation

- Windows-first, cross-platform local process observation.
- Directly observed processes use a synthesized observe-only `containment_id`. Broker-launched Windows processes instead receive a private Job Object identifier held by the live broker.
- Optional executable-path matching where available.
- Reconciliation classes: `MATCH`, `MISSING`, `MISMATCH`, `UNREACHABLE`.
- Identity mismatch or unavailable evidence can quarantine a relevant active lease. Termination exists only for an exact broker-owned Job Object during candidate-bound closeout.

#### Admission preflight

- Project and worktree collision checks.
- Exact candidate SHA-256 conflict checks.
- TCP and UDP listener checks across IPv4 and IPv6.
- Unknown listener detection without process termination.
- Machine-readable `ALLOW`/`BLOCK` results and blocker codes.

#### Integrity and fail-closed behavior

- Exact normalized schema/trigger attestation inside verified transactions.
- Foreign-key and SQLite storage-class validation.
- SHA-256 hash-chained audit with transactional head/count metadata.
- Audit-sealed lease, observation and ownership projections.
- Verified reads hold one SQLite snapshot for the complete decision.
- Interrupted reads, failed commits and failed cleanup cannot leave a reusable pending transaction.
- Schema, projection and ownership tampering block reopen, reads and mutations.

#### Operator surfaces

- Query/admission CLI: `doctor`, `init`, `list`, `inspect`, `preflight` — structured JSON by default, optional `--format table` for humans, OS-local default registry (`OBVERI_REGISTRY` or platform default), and automatic Git worktree candidate hashing (`--candidate auto`). These commands do not expose direct broker lifecycle mutations.
- Live Black Box Cockpit UI: `obveri ui` — loopback-only local dashboard connected to your real SQLite registry, hash-chained audit tape, host doctor checks, live admission preflight, and 1-click MCP config (`EN / ไทย`, zero external CDNs, no kill capability). See [`docs/DESIGN_SYSTEM_PROMPT.md`](docs/DESIGN_SYSTEM_PROMPT.md).
- Zero-dependency stdio MCP server: `obveri mcp` (plus `obveri mcp --print-config`) exposing read-only diagnostics, candidate hashing, inspection, and preflight to MCP-compatible coding agents.
- Bounded Windows orchestration CLI: `obveri run [options] -- <direct.exe> [args...]`; this is not a general direct broker-mutation surface.
- Executable current-process demo.
- Evidence Cockpit interaction and motion prototype.
- Structured JSON failures suitable for callers and CI wrappers.

#### Windows Golden Path broker alpha

- One broker per state directory, with a new epoch on each start and strict corruption refusal. Duplicate durable JSON keys and persisted lease controls whose DPAPI envelope cannot decrypt to an exact 32-byte ownership token are rejected before any epoch rewrite. Different state directories can host different brokers under the same Windows user.
- Native Windows Named Pipe transport with a protected current-user/System DACL and kernel-enforced remote-client rejection. The server validates the connected client's effective token through pipe-bound impersonation; the client validates the reported server process token, with a residual PID-reuse race mitigated but not eliminated by the subsequent server HMAC proof. HMAC-SHA256 mutual authentication binds the fixed `local-operator` credential role and fresh nonces, while the server independently applies its configured `broker.request` credential capability gate before dispatch. Connect, accept, authentication, read, write, and shutdown waits are bounded and cancellable; the DPAPI-protected key and canonical JSON message boundary still do not distinguish mutually hostile processes running under the same authorized Windows account.
- Durable request journal with `PENDING → COMPLETED` semantics. A crash-window request becomes `REQUEST_INDETERMINATE` and is never re-executed automatically.
- Registry admission rechecks unresolved project/worktree/candidate/declared-port conflicts inside the same `BEGIN IMMEDIATE` transaction as lease insertion. Brokers using different state directories cannot both admit the same scope **when they share one registry database**; separate registry databases do not coordinate admission.
- Suspended `CreateProcessW` with canonical `argv[0]` supplied explicitly as `lpApplicationName` and atomic creation-time membership in a private kill-on-close Job Object through `PROC_THREAD_ATTRIBUTE_JOB_LIST`, followed by durable control plus fenced `STARTING` lease registration, then resume and `ACTIVE`. Workload instructions do not run before durable intent exists, and there is no post-creation Job-assignment window. This path requires Windows 10 or Windows Server 2016 and later; unsupported hosts fail closed rather than falling back to racy assignment.
- Spawn/register compensation terminates the Job if durable lease registration fails.
- Status records exact continuity evidence without forcing invalid or self-transitions. Broker loss closes Jobs; a successor moves missing startup/cleanup resources to terminal `MISSING` instead of adopting them silently. Windows liveness comes from a signaled process handle, not the ambiguous `STILL_ACTIVE` exit-code value.
- Candidate-bound closeout accepts exact live or naturally exited owned processes, retries `DRAINING`/`CLEANUP_BLOCKED`, and commits `CLOSED` only after Windows Job accounting reports zero active processes plus point-in-time root-PID and declared-port absence evidence. A durable `RELEASE_PENDING` tombstone is committed before checked native-handle release; release or tombstone-removal failure remains retryable, and terminal status/receipt replay no longer requires live containment authority.
- Immutable SHA-256-addressed cleanup receipts bind candidate, command, generation, runtime identity, separate Job/PID/port observation timestamps and registry evidence digests. Every replay path revalidates the complete schema and authoritative lease/registry bindings, including again under the deny-write lock before authority retirement.
- Broker CLI entry points: `obveri-broker serve` and `obveri-broker call`.

### Intentionally not implemented yet

- Token rotation, authenticated adoption or recovery.
- TTL renewal and dual owner/resource heartbeats.
- POSIX process-group/cgroup containment and non-Windows lifecycle service.
- Hostile-same-user separation or multiple independently issued agent credentials beyond the credential-bound local-operator role.
- Environment/secret injection and shell-string execution. Broker children receive a small allowlisted environment rather than inheriting broker secrets. Arbitrary absolute executables are still accepted, so production-capable effects are **not** technically prevented yet.
- Docker, systemd, Kubernetes, CI or remote-runner adapters.
- Test/artifact attestation and deploy enforcement; current receipts attest local lifecycle cleanup only.
- Live Cockpit projection from an authoritative broker.

---

## Core design principles

### 1. Trust evidence, not memory

Conversation history, process labels and agent claims are context—not authority. Decisions use durable registry state plus fresh OS observation.

### 2. Identity is more than PID

A PID can be reused. Continuity checks bind identity to host, boot and process start time, plus executable evidence where available. Direct observation still uses a synthesized observe-only marker. The Windows alpha's broker-launched path uses a live private Job Object as containment authority and refuses closeout if that handle is unavailable.

### 3. A branch name is not a candidate

The preferred identity is a revision/diff/artifact digest. Git-less projects can use a deterministic snapshot digest with a lower declared assurance level.

**Phase 1A does not derive or attest this digest.** It validates only that the caller supplies 64 hexadecimal SHA-256 characters, then compares that opaque value consistently. Each integration must define which canonical bytes it hashes, retain the provenance and use the same recipe for registration and preflight. Examples of integration-owned recipes include:

```bash
# Commit identity: hash the canonical full commit identifier.
git rev-parse --verify HEAD | tr -d '\r\n' | sha256sum

# Tracked Git changes only: includes staged and unstaged changes to tracked
# files, but excludes every untracked file.
git diff --binary HEAD | sha256sum

# Built artifact: hash the bytes that will actually run or ship.
sha256sum dist/application.whl
```

These recipes express different subjects and assurance levels; their digests are not interchangeable. A future receipt layer will bind the recipe, subject and provenance instead of trusting an unexplained caller-supplied value.

### 4. Admission and continuity are separate contracts

- **Admission** asks whether a new action may enter a scope.
- **Continuity** asks whether an existing resource is still the exact resource recorded by its lease.

An admission `ALLOW` is not a promise that a resource stays healthy. A continuity `MATCH` is not permission to start unrelated work.

### 5. Ownership requires fencing

A paused old agent can wake after a successor takes over. Generation-bound ownership makes stale controllers cryptographically and transactionally unable to mutate current state.

### 6. Unknown is not dead—and not safe

`MISSING`, `MISMATCH`, `UNREACHABLE` and unknown listeners mean different things. Ambiguity blocks only the affected scope unless policy explicitly escalates it.

### 7. Observe before control

The current slice proves identity, state, migration, conflict and audit contracts while restricting destructive capability to exact broker-owned Windows Jobs. Unknown or mismatched processes remain non-destructive and fail closed.

### 8. Stop requested is not cleanup complete

The Windows alpha requires broker-owned Job termination plus PID and declared-port absence before declaring `CLOSED`. Dependent-resource DAG verification remains target architecture.

### 9. Native managers keep execution authority

Obveri should integrate with systemd, Docker, Kubernetes and CI—not become a competing process manager.

### 10. Assurance must be declared

`observe_only`, revision-bound identity, target owned containment and external attestation are different trust levels. The UI and receipts must expose the level instead of implying certainty.

---

## How Obveri makes a decision

This is the explicit decision framework behind the system—not hidden agent reasoning.

1. **What is the requested scope?** Project, worktree, candidate digest, ports and intended operation.
2. **Can the durable registry be trusted?** Schema, foreign keys, storage classes, audit and authoritative projections must verify in one snapshot.
3. **Is there unresolved durable ownership?** Active leases are compared by project, worktree, candidate and declared ports.
4. **What does the OS say now?** Continuity observers inspect full process identity. Admission's port scan currently correlates listeners to active leases by declared port + PID only; memory never substitutes for observation.
5. **Does continuity identity match exactly enough for the declared assurance?** PID alone never passes an exact continuity check.
6. **Does the caller have current mutation authority?** State, fence generation and token verifier must match atomically.
7. **What is the narrowest safe result?** `ALLOW`, `BLOCK` or a quarantined state is scoped to the affected resource whenever possible.
8. **Can the result be audited without exposing secrets?** Semantic events are public; private token verifier material and raw chain internals remain internal.

### Decision outcomes

| Evidence state | Result | Why |
|---|---|---|
| Registry valid, no lease conflict, requested ports clear | `ALLOW` | No known blocker in the requested scope |
| Same project, unresolved lease, different caller-supplied candidate digest | `CANDIDATE_CONFLICT` | Existing runtime/evidence declares a different candidate identity |
| Requested worktree already has unresolved lease | `WORKTREE_CONFLICT` | Two owners could act on the same mutable tree |
| Requested port overlaps unresolved lease | `LEASE_PORT_CONFLICT` | Durable ownership already claims that port |
| Live listener's port + PID pair is not declared by an active lease | `UNKNOWN_PORT_LISTENER` | Activity is present but admission cannot correlate it to an active lease; this is not an exact continuity check and the process is not killed |
| Durable identity equals live OS identity | `MATCH` | Continuity evidence agrees |
| Exact process no longer exists | `MISSING` | Absence is evidence, not cleanup proof |
| PID/resource exists but identity differs | `MISMATCH` → quarantine when applicable | Reuse or drift is possible |
| Observation cannot be trusted or completed | `UNREACHABLE` → quarantine when applicable | Ambiguity fails closed |
| Schema/audit/projection cannot be verified | Error / block | The registry cannot serve as authority |

---

## How it works

### Current Phase 1A architecture

```mermaid
flowchart LR
    Caller[Agent / CLI / integration]
    Intent[Project + worktree + candidate + ports]
    Library[Obveri library]
    Registry[(Local SQLite registry v2)]
    Observer[Read-only OS observers]
    CLI[Query/admission CLI<br/>doctor · list · inspect · preflight]
    Audit[Hash-chained audit + sealed projections]

    Caller --> Intent --> Library
    CLI --> Library
    Library <--> Registry
    Library --> Observer
    Observer --> Library
    Registry --> Audit
```

> Query/admission integrations can still call the library directly. Golden Path lifecycle mutations go through the local broker, but direct filesystem/database writers remain outside this incremental trust boundary.

### Target whole-system architecture

```mermaid
flowchart TB
    Policy[Approved intent / TOR / policy]
    Clients[Agents · CLI · Cockpit · integrations]
    Broker[Per-user Resource Broker<br/>authenticated local IPC]
    Engine[Lease + fencing + policy + reconciler]
    Local[Local OS / process groups / Job Objects]
    Native[Docker · systemd · Kubernetes · CI adapters]
    Store[(Operational registry)]
    Receipts[Content-addressed evidence receipts]
    UI[Evidence Cockpit]

    Policy --> Broker
    Clients <--> Broker
    Broker --> Engine
    Engine <--> Local
    Engine <--> Native
    Engine <--> Store
    Engine --> Receipts
    Store --> UI
    Receipts --> UI
```

The Windows alpha now implements the narrow broker topology for caller-declared low-risk local commands: one locked broker per state directory, trusted-user shared-key pipe, Job handles, fenced start/status/closeout and cleanup receipts. It does **not** yet enforce one canonical broker across every state directory for a Windows user, derive or authorize agent roles from the OS principal, implement adoption/TTL, or prevent external/production effects.

---

## End-to-end flows

### Flow A — Admission before a new action

```mermaid
sequenceDiagram
    participant C as Caller
    participant V as Obveri
    participant R as Verified registry snapshot
    participant O as OS port observer

    C->>V: preflight(project, worktree, candidate, ports)
    V->>R: attest schema + audit + projections
    R-->>V: unresolved leases in one snapshot
    V->>O: inspect requested TCP/UDP listeners
    O-->>V: live PIDs/listeners
    V-->>C: ALLOW or BLOCK + blocker codes
```

1. The caller provides a project, optional worktree, 64-character candidate SHA-256 and requested ports.
2. Obveri opens one verified SQLite snapshot.
3. It checks unresolved lease conflicts by project, worktree, candidate and declared ports.
4. It performs a read-only live listener scan.
5. It returns `allowed: true` only when no blocker applies.
6. The query-only `preflight` CLI still leaves the external caller to decide. The separate Windows Golden Path broker re-runs preflight and owns spawn/stop for its narrow action contract.

**Known boundary:** query-only `preflight` has no atomic reservation. Broker `start` atomically reserves unresolved registry scope during lease insertion across state directories that share one registry database. Separate registries are independent admission domains and can admit the same scope. The broker also does not pre-bind a requested network socket; an external bind can still race observation.

### Flow B — Continuity for an existing resource

```mermaid
sequenceDiagram
    participant I as Integration
    participant V as Obveri registry
    participant O as OS observer

    I->>V: read lease from verified snapshot
    V->>O: observe expected PID/resource
    O-->>V: host + boot + PID + start time + identity marker
    V->>V: classify MATCH / MISSING / MISMATCH / UNREACHABLE
    alt classification does not require a state change
        V->>V: atomically record observation + audit
    else lifecycle state must change
        I->>V: expected generation + ownership token
        V->>V: fenced CAS + observation + state + audit
    end
    V-->>I: classification and current state
```

- Observation-only reconciliation can record evidence without ownership credentials.
- If reconciliation changes lifecycle state, current generation and ownership token are mandatory.
- Authority, compare-and-swap and audit failures roll back the observation and state mutation together.

### Flow C — Owned registration and transition

```text
secure random 32-byte token
        │ kept by integration; never printed/persisted as plaintext
        ▼
register REQUESTED lease at generation 1
        │ transaction: lease + ownership verifier + audit
        ▼
transition(expected state + generation + token)
        │ BEGIN IMMEDIATE → verify schema/audit/projections → CAS → audit → commit
        ├─ success: new durable state
        └─ any failure: rollback; stale authority receives FENCED
```

### Flow D — Registry open and migration

```text
local path checks
  → SQLite open
  → existing schema/version attestation OR atomic fresh initialization
  → v1 full verification
  → write-lock + version recheck + atomic v2 migration (when required)
  → final schema/audit/projection verification in one read transaction
  → return usable registry handle
```

A partial migration never becomes accepted truth. Existing v1 leases receive discarded random verifier material and remain read-only for owner mutations until authenticated recovery/adoption exists.

### Complete registry lifecycle contract

```mermaid
stateDiagram-v2
    [*] --> REQUESTED
    REQUESTED --> PREPARING
    REQUESTED --> ABANDONED
    PREPARING --> STARTING
    PREPARING --> ABANDONED
    PREPARING --> START_FAILED
    STARTING --> ACTIVE
    STARTING --> START_FAILED
    STARTING --> QUARANTINED
    ACTIVE --> RENEWED
    ACTIVE --> SUSPECT
    ACTIVE --> DRAINING
    ACTIVE --> CLEANING
    ACTIVE --> FAILED
    ACTIVE --> MISSING
    ACTIVE --> QUARANTINED
    RENEWED --> ACTIVE
    RENEWED --> SUSPECT
    RENEWED --> DRAINING
    SUSPECT --> ACTIVE: exact reconciliation
    SUSPECT --> ORPHANED: owner continuity lost
    SUSPECT --> MISSING
    SUSPECT --> QUARANTINED
    ORPHANED --> ADOPTING: authenticated adoption
    ORPHANED --> QUARANTINED
    ORPHANED --> EXPIRED
    ORPHANED --> DRAINING
    ADOPTING --> ACTIVE: rotate token + generation
    ADOPTING --> QUARANTINED
    QUARANTINED --> DRAINING
    QUARANTINED --> CLEANING
    EXPIRED --> DRAINING
    EXPIRED --> CLEANING
    DRAINING --> CLEANING
    DRAINING --> CLOSED
    DRAINING --> CLEANUP_BLOCKED
    CLEANING --> CLOSED: cleanup verified
    CLEANING --> CLEANUP_BLOCKED
    CLEANUP_BLOCKED --> CLEANING
```

The Phase 1A registry validates this full state/transition graph and fences its mutation API. That does **not** mean Phase 1A performs every action named by the states: broker-owned spawn, adoption, TTL and cleanup orchestration remain later phases.

---

## Evidence Cockpit

### Live Black Box Cockpit (`obveri ui`)

[![Obveri Live Black Box Cockpit showing flight recorder ledger, auto-selected lease evidence inspector, hash-chained audit tape, live admission preflight, host doctor checks and MCP config](docs/images/obveri-blackbox-cockpit.png)](docs/images/obveri-blackbox-cockpit.png)

*Live local flight recorder (`obveri ui`, loopback-only `127.0.0.1`, read-only inspection & admission preflight, `EN / ไทย` toggle). Click for the full-resolution image.*

Launch the live cockpit against your local SQLite registry:

```bash
uv run obveri ui
```

What you can inspect live on localhost:

- **Flight Recorder Ledger:** filterable active, blocking, and closed leases with declared ports, fence generation, and SHA-256 candidate digests.
- **Black Box Evidence Inspector:** exact runtime identity (`PID`, containment ID, owner/session) and the tamper-evident **Hash-Chained Audit Tape** (`#sequence`, state transitions, reasons, timestamps).
- **Live Safety Brake (Preflight):** run read-only `ALLOW` / `BLOCK` admission checks directly against any project path and port list.
- **Host Readiness (Doctor) & MCP:** live environment health checks plus 1-click JSON config copy for Claude Code, Cursor, Codex, and Antigravity.

> `obveri ui` binds strictly to loopback (`127.0.0.1`, `localhost`, `::1`), enforces a route allowlist and strict CSP headers, never silently creates a missing registry, and exposes **no process-kill or broker-mutation controls**.

<details>
<summary><strong>Historical Phase 0 Design Prototype</strong> (fictional sample data · <code>examples/serve_cockpit.py</code>)</summary>

<br>

[![Obveri Evidence Cockpit design prototype showing admission and continuity lanes, fictional resource state, simulated audit continuity and a sample allow decision](docs/images/evidence-cockpit-overview.png)](docs/images/evidence-cockpit-overview.png)

*Phase 0-origin design prototype (`docs/phase0-cockpit.html`): fictional sample data illustrating the admission and continuity lanes, not an authoritative live registry projection.*

Run the static prototype locally:

```bash
uv run python examples/serve_cockpit.py
```

Then open <http://127.0.0.1:8765/>. Stop the preview with <kbd>Ctrl</kbd>+<kbd>C</kbd>.

</details>

---

## Website artifact

The approved outcome-first English landing page and its localized Thai counterpart at `/th/` are built as one dependency-free, commit-addressed static artifact for Cloudflare Pages. The release builder resolves one full Git commit and reads only an explicit allowlist of blobs from that immutable object into `dist/site-<full-commit>`; it does not publish mutable working-tree bytes or recursively copy repository code, documentation, Git metadata or local operational state.

After the website changes exist in a reviewed commit, substitute that exact full commit ID:

```bash
python scripts/build_website.py --commit <approved-full-commit>
python -m http.server 8765 --bind 127.0.0.1 --directory dist/site-<approved-full-commit>
```

The English and Thai pages have no analytics, cookies, form submission or backend. Their language switch is a normal same-origin link, reciprocal canonical/`hreflang` metadata is included, and the sitemap lists both routes. The Alpha request opens a local preview dialog and sends no data. The immutable build contract, Direct Upload configuration, header verification, release-owner gates and rollback are documented in [`docs/WEBSITE_OPERATIONS.md`](docs/WEBSITE_OPERATIONS.md). Building or previewing locally does not authorize repository publication, Cloudflare access, DNS changes or deployment.

---

## Quick start

### One-command Windows run MVP

On Windows, `obveri run` hashes the current Git worktree, starts one direct `.exe` through an embedded Job-Object broker, attaches only stdin/stdout/stderr, waits, performs candidate-bound closeout, and returns the child's raw DWORD only after a verified `CLOSED` receipt and bounded broker shutdown:

```bash
obveri run --port 8080 -- python.exe -m http.server 8080
```

The literal `--` is required. Shell strings and `.cmd`, `.bat`, `.ps1` or `.com` targets are rejected. Wrapper framing is stderr-only; authoritative discovery begins at `%LOCALAPPDATA%/obveri-run-<wrapper-pid>.v1.json`, which points to the fsynced JSONL stream and final receipt/evidence. `obveri run` has no campaign option: for the v7 campaign, follow the runbook and set process-scoped `LOCALAPPDATA` to the precreated `<locator-root>/<campaign-id>/`, while keeping explicit registry/runtime/result paths outside that locator-only directory. Reuse a request ID only for an exact transport retry; logical reconciliation polls always use fresh IDs. Ctrl+C returns `130` only after a candidate-bound `CLOSED` receipt, bounded broker shutdown and cleanup observations are all verified, including an interrupt arriving after clean close. Other late faults remain runtime failures. Broker-owned registry connections require SQLite WAL mode so concurrent wrappers see stable sidecar identities during preflight; failure to negotiate WAL blocks startup. Evidence uncertainty returns `2` and never a child code. This remains a trusted-user, local, low-risk Windows path—not deployment authority or test/artifact attestation.

The run surface accepts explicit `--registry`, `--runtime-root`, `--result-jsonl`, repeatable `--port`, `--cleanup-observe-seconds`, `--actor`, `--session`, `--client-id`, `--template-id`, `--workload-category` and `--concurrency-scenario` options. The frozen v7 T01–T12, 50-run protocol and read-only objective evaluator are documented in [`docs/DOGFOOD_RUNBOOK.md`](docs/DOGFOOD_RUNBOOK.md); run `scripts/evaluate_run_dogfood.py` against its canonical evidence manifest without executing workloads.

### Requirements

- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/)

After separate release authorization opens the planned public source destination, clone it and pin the reviewed commit before running operational commands:

```bash
git clone https://github.com/obveri/obveri.git
cd obveri
git checkout <reviewed-commit>
```

### Diagnose the local command surfaces

Run the read-only doctor before opening or creating durable state:

```bash
uv run obveri doctor \
  --registry "$PWD/.obveri/resources.db" \
  --state-dir "$PWD/.obveri/broker" \
  --receipt-dir "$PWD/.obveri/broker/receipts"
```

The doctor probes the active `obveri` and `obveri-broker` launchers, verifies their command identity and reports package/platform readiness. On Windows it can attest supplied storage paths as local and non-reparse without opening or creating them; on macOS/Linux it warns that mount locality still requires external operator verification. It emits structured JSON with `PASS`, `WARN` and `BLOCK` checks. Exit `0` means no blocker was found, exit `2` means readiness is blocked and exit `1` is a usage/runtime failure. A doctor pass is diagnostic evidence only; it does not initialize a registry, reserve resources, attest a candidate or authorize lifecycle actions.

The Windows broker also runs this readiness policy internally for every `start`; callers cannot substitute their own report. Package, platform, both launcher identities and the selected registry/state/receipt paths must be present in one internally consistent read-only report. A `BLOCK`, malformed report or probe failure returns the safe `READINESS_BLOCKED` code before preflight, process preparation or lease registration. `WARN` remains admissible under `broker-start-readiness-v1`. A successful completed start response binds the lease and candidate to the observation time, sanitized count summary and SHA-256 digest of the full report. The durable request journal replays that exact response but does not persist raw doctor checks, launcher output or paths in the response evidence.

### Run the executable demo

```bash
# The directory must be new/empty because the demo registers a fixed sample lease ID.
DEMO_DIR=.demo-first-run
uv run python examples/phase0_demo.py --directory "$DEMO_DIR"
```

For another run, choose a new directory or remove only the disposable demo directory you created. Successful JSON includes:

```json
{
  "reconcile": {"classification": "MATCH", "state": "ACTIVE"},
  "conflicting_preflight_allowed": false,
  "clear_preflight_allowed": true,
  "audit_chain": "verified",
  "automatic_kill_capability": false
}
```

The demo:

1. observes its own real process;
2. generates an in-memory 32-byte ownership token;
3. registers a generation-1 lease;
4. advances it through `PREPARING`, `STARTING` and `ACTIVE`;
5. reconciles exact process identity;
6. blocks a different candidate in the same scope;
7. allows an unrelated scope;
8. verifies the audit chain;
9. proves the observer has no kill capability.

### Run the CLI

```bash
# Query the same registry created by the demo.
uv run obveri --registry "$DEMO_DIR/resources.db" list

# Inspect the lease, observations and semantic audit events created above.
uv run obveri --registry "$DEMO_DIR/resources.db" inspect demo-current-process

# Use a concrete, shell-safe 64-hex sample for an unrelated clear scope.
CANDIDATE_SHA256=0000000000000000000000000000000000000000000000000000000000000000
uv run obveri --registry "$DEMO_DIR/resources.db" preflight \
  --project "$PWD/quickstart-clear" \
  --worktree "$PWD/quickstart-clear" \
  --candidate "$CANDIDATE_SHA256"
```

Exit codes are `0` for allowed/success, `2` for a doctor or preflight block and `1` for registry/runtime/usage failure. Results and failures are structured JSON (`--help` remains human-readable). `doctor` is read-only; the other query commands may open, initialize or migrate the caller-selected registry. The CLI has no direct `register`, `transition`, `start`, `stop`, `adopt` or `cleanup` broker-mutation command; `run` is the separate bounded Windows orchestration surface documented above.

### Run the Windows Golden Path broker alpha

From a reviewed source checkout, start one broker for one state directory:

```bash
BROKER_STATE=C:/Users/me/AppData/Local/obveri/broker
REGISTRY=C:/Users/me/AppData/Local/obveri/resources.db
uv run obveri-broker serve --registry "$REGISTRY" --state-dir "$BROKER_STATE"
```

In another terminal, create `start.json` with the strict payload below. Use an absolute executable and replace the paths, digest and port:

```json
{
  "lease_id": "lease-preview-001",
  "project_path": "C:/work/app",
  "worktree_path": "C:/work/app",
  "owner_actor_id": "agent:local",
  "owner_session_id": "session:001",
  "candidate_digest": "0000000000000000000000000000000000000000000000000000000000000000",
  "argv": ["C:/Python311/python.exe", "-m", "http.server", "8080"],
  "cwd": "C:/work/app",
  "declared_ports": [8080],
  "risk_class": "low"
}
```

Then run the lifecycle with a unique request ID for each distinct operation:

```bash
uv run obveri-broker call --state-dir "$BROKER_STATE" \
  --request-id req-start-001 --action start --payload-json @start.json

uv run obveri-broker call --state-dir "$BROKER_STATE" \
  --request-id req-status-001 --action status \
  --payload-json '{"lease_id":"lease-preview-001"}'

uv run obveri-broker call --state-dir "$BROKER_STATE" \
  --request-id req-close-001 --action closeout \
  --payload-json '{"lease_id":"lease-preview-001","candidate_digest":"0000000000000000000000000000000000000000000000000000000000000000"}'
```

Receipts are written under `$BROKER_STATE/receipts/`. Stop the broker with <kbd>Ctrl</kbd>+<kbd>C</kbd>; kill-on-close Jobs terminate any still-owned children. A network retry of the **same operation and payload** must reuse its request ID. `REQUEST_INDETERMINATE` means the broker will not guess whether a crash-window effect occurred. `CLEANUP_BLOCKED` retains authority for recovery: inspect status/evidence, correct the observer or port issue, then repeat `closeout` with a **new** request ID because the prior failure response is durably replayed. Other stable codes include `INVALID_PAYLOAD`, `PREFLIGHT_BLOCKED`, `CANDIDATE_MISMATCH`, `CONTAINMENT_UNAVAILABLE`, `IDENTITY_MISMATCH` and `INTERNAL_ERROR`.

### Integrate the library

Direct registry mutation operations remain **library integration operations, not commands on the read/admission `obveri` CLI**. The Windows alpha exposes only the fenced broker lifecycle shown above. The executable Phase 1A registry demo remains the canonical direct-library integration example: [`examples/phase0_demo.py`](examples/phase0_demo.py).

Core integration responsibilities:

- generate ownership tokens with a cryptographically secure random source;
- retain tokens outside the registry and never log them;
- register only exact candidate/resource identity;
- provide expected generation and token for every state-changing operation;
- treat `RegistryUnavailable`, fencing and preflight blockers as stop conditions;
- never infer cleanup or ownership from an `ALLOW` result alone.

## Agent skills

This repository ships one Hermes skill: [`skills/obveri`](skills/obveri/), the `/obveri` workflow.

Inspect the public Skill files from a reviewed commit before installing them; never place a token in a URL. From that pinned checkout, identify the exact target Hermes home first. Run `hermes profile show default` for the default profile or `hermes profile show <name>` for a named profile, then copy the reported `Path:` value exactly. Hermes homes are platform-specific; do not derive one from `$HOME` or assume a `.hermes/profiles` layout.

Set `TARGET_HERMES_HOME` to that reviewed value and choose a separate absolute local directory for disposable readiness paths. The target Hermes home must already exist. From the pinned checkout, run the transactional installer; it acquires the profile lock and recovers any interrupted transaction first, then runs `obveri doctor` before any new Skill installation or mutation, installs only the requested reviewed skill directories, verifies exact bytes and SHA-256, confirms discovery through the selected Hermes profile, and revalidates the live trees before committing the transaction:

The `.obveri-team-skill.lock` file is persistent coordination metadata and may remain in the reviewed Hermes home after the process releases its OS lock.

```bash
hermes profile show default
# Or, for a named profile:
hermes profile show <name>

TARGET_HERMES_HOME="/paste/the/exact/Path/value/here"
TARGET_OBVERI_RUNTIME="/paste/an/absolute/local/runtime/path/here"

# Canonical skill only by default. All path values must be absolute native paths.
uv run python scripts/install_team_skill.py \
  --hermes-home "$TARGET_HERMES_HOME" \
  --registry "$TARGET_OBVERI_RUNTIME/registry.sqlite" \
  --state-dir "$TARGET_OBVERI_RUNTIME/state" \
  --receipt-dir "$TARGET_OBVERI_RUNTIME/receipts"

# Verify the exact profile that received the files.
HERMES_HOME="$TARGET_HERMES_HOME" hermes skills list
```

Success exits `0` with one JSON result whose code is `TEAM_SKILL_READY`, the sanitized doctor summary, Skill v1.3.0 version, source SHA-256 and `installed`, `unchanged` or `replaced` status. A blocker exits `2` before reporting readiness. The installer never installs the Python package, creates a Hermes profile, derives a profile path, prints raw doctor checks or silently overwrites a different Skill.


Run `/reload-skills` or start a new conversation if the slash command is not yet visible.

---

## Data and trust model

| Layer | Purpose | Current authority |
|---|---|---|
| Approved contract/policy | Defines what may happen and required evidence | Human-approved architecture/policy |
| Operational registry | Current lease, ownership verifier, observations, state and audit | SQLite transactions + CAS + attestation |
| Runtime observation | Reports what the OS currently sees | Trusted local OS API/system tool, read-only |
| Public CLI projection | Supports list, inspect and admission decisions | Recomputed from a verified registry snapshot |
| Finalized receipt | Records lifecycle/resource cleanup evidence only—not artifact or test attestation | Current alpha: canonical SHA-256-addressed local evidence; external attestation remains target architecture |
| Cockpit | Explains state, evidence and blockers | Prototype today; target projection, never sole authority |

### What is persisted

- lease identity and lifecycle state;
- project/worktree and candidate digest;
- declared ports and exact resource identity;
- generation-bound ownership-token verifier;
- runtime observations;
- semantic audit payloads and internal hash-chain/projection seals.

### What is not persisted or exposed by default

- plaintext ownership tokens;
- raw environments or secrets;
- control capability derived from caller-supplied labels;
- private ownership projection seals/raw chain hashes through public audit APIs.

---

## Failure behavior

| Failure | Behavior |
|---|---|
| Unknown or corrupt schema/version | Refuse registry use; never silently recreate empty state |
| Missing/malformed SQLite storage type | Fail closed before serving the decision |
| Audit edit, tail deletion or projection divergence | Block reopen, read and mutation |
| Required trigger/DDL changed | Fail schema attestation inside the verified transaction |
| Stale/wrong ownership token or generation | Generic fenced rejection without authority oracle detail |
| Mutation body/audit/commit failure | Roll back lease, ownership and audit together |
| Read interruption or cleanup failure | Roll back or close the connection; do not reuse stale snapshot state |
| Observation unavailable | Record/return `UNREACHABLE`; quarantine when lifecycle policy requires |
| Identity mismatch | Record `MISMATCH`; quarantine relevant active state; never auto-kill |
| Unknown port listener | Block colliding scope and report that it was not stopped |
| POSIX remote mount cannot be proven local | Operator must verify the mount externally; authoritative use is not claimed |

---

## Security boundary

The current implementation is deliberately conservative:

- The public query/admission CLI has no stop or kill command. The separate Windows alpha broker can terminate only its exact owned Job during candidate-bound closeout.
- Production resources are observe-only by policy.
- Unknown production reach is denied in the target policy model.
- Direct writers with filesystem access to the SQLite database are outside the current library boundary.
- The in-database hash chain is tamper-evident, not administrator-proof.
- An attacker who can rewrite the entire registry and recompute every seal remains outside the current threat model.
- Current Phase 1A explicitly sets `foreign_keys=ON` and `synchronous=FULL`; WAL, `trusted_schema=OFF` and an explicitly configured connection timeout are target broker settings, not current claims.
- The registry must be on a verified local filesystem. Do not place it on NFS, SMB or a synced folder.

Obveri is not a mathematical proof system. “Proof” here means a verifiable evidence bundle about digest-identified subjects under a declared policy and assurance level.

---

## What Obveri is not

- Not a process manager or scheduler.
- Not a replacement for Docker, Kubernetes, systemd, Temporal or CI.
- Not a deployment controller.
- Not a secret vault.
- Not a guarantee that orphan processes cannot exist outside registered adapters.
- Not “exactly once” execution.
- Not proof that code is bug-free or a deployment is safe.

---

## System roadmap

| Phase | Scope | Status |
|---|---|---|
| **0 — contract proof** | Resource Lease v1, SQLite registry, observe/reconcile, list/inspect/preflight, executable demo, no automatic kill | Released |
| **1A — fenced ownership** | Registry v2, mandatory owned registration, generation/token/state CAS, stale-owner rejection, atomic migration | Current candidate |
| **1B — Windows local broker** | Trusted-user alpha implements secured native Named Pipe IPC with direct Win32 peer-token checks, per-state-directory lock/epoch, idempotent spawn saga, atomic Job containment, status heartbeat and verified closeout; canonical per-user location, hostile-same-user separation and TTL/adoption remain planned | Current alpha |
| **1C — macOS and Linux local brokers** | Unix-domain socket transport, native process identity, owned descendant containment, crash recovery and the same start/status/closeout contract; each OS must pass the published native acceptance bar | Planned and requires on-device verification |
| **2 — evidence binding** | Alpha cleanup receipts are implemented; artifact/test lineage, deploy barriers and live Cockpit projection remain planned | Partial |
| **3 — adapters** | Hermes, Docker/Compose, CI, then observe-only systemd/Kubernetes | Planned |
| **4 — multi-host** | Attested coordination after local dogfood proves value | Future |

### The target broker contract

The approved later-phase architecture uses one stable broker per user/machine:

- clients authenticate over a user-restricted local pipe/socket;
- the broker derives OS principal rather than trusting payload identity;
- only the broker writes operational state;
- the broker owns containment handles and fencing/adoption authority;
- owner heartbeat and resource heartbeat remain separate signals;
- automatic cleanup is limited to exact + contained + expired + policy-approved local resources;
- production and unknown resources remain observe-only.

See the full [Resource Continuity Architecture](docs/RESOURCE_LEASE_ARCHITECTURE.md).

---

## Repository map

```text
assets/brand/                  Obveri identity assets
schemas/resource-lease.v1...  Stable cross-system Resource Lease contract
src/obveri/registry.py      SQLite registry, migration, fencing and audit
src/obveri/observer.py      Read-only local process observation
src/obveri/reconcile.py     Identity classification and atomic evidence update
src/obveri/preflight.py     Project/worktree/candidate/port admission checks
src/obveri/cli.py           JSON list/inspect/preflight CLI
skills/obveri/SKILL.md        Obveri Hermes Skill v1.3.0
scripts/install_team_skill.py Fail-closed transactional team onboarding verifier
examples/phase0_demo.py       Executable end-to-end current-process demo
examples/serve_cockpit.py     Restricted local Cockpit preview server
docs/phase0-cockpit.html      Interactive sample-data UI prototype
docs/RESOURCE_LEASE_...       Approved architecture and decision record
docs/OBVERI_IDENTITY_...      Obveri-only breaking identity decision
docs/CROSS_PLATFORM_...       Windows/macOS/Linux verification contract
tests/                        TDD regression, tamper and concurrency coverage
```

---

## Verification discipline

Implemented behavior is developed with failing tests first and reviewed against a frozen staged-diff checksum.

The suite covers:

- fresh initialization and atomic migration;
- concurrent openers and stale connections;
- schema, storage, audit and projection tampering;
- fenced ownership and stale generation rejection;
- compare-and-swap concurrency;
- transaction interruption, commit failure and cleanup failure;
- exact identity reconciliation;
- project/worktree/candidate/port preflight;
- CLI, demo and Cockpit serving boundaries.

Run the gates:

```bash
uv run python -m unittest discover -s tests -v
uv run python -m compileall -q src examples tests
uv lock --check
```

Point-in-time verification records from identities predating the hard cut are intentionally not retained in this tree. Current claims must be regenerated from the current candidate and its actual test output.

---

## Architecture records

- [Approved Resource Continuity Architecture](docs/RESOURCE_LEASE_ARCHITECTURE.md)
- [Executive decision brief](docs/RESOURCE_LEASE_DECISION_BRIEF.md)
- [Obveri identity hard-cut decision](docs/OBVERI_IDENTITY_HARD_CUT.md)
- [Resource Lease v1 JSON Schema](schemas/resource-lease.v1.schema.json)
- [Evidence Cockpit prototype](docs/phase0-cockpit.html)

---

## Community and project policies

- [Contributing](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Governance and decision rights](GOVERNANCE.md)
- [Security policy and private reporting](SECURITY.md)
- [Support boundary](SUPPORT.md)
- [Privacy and data handling](docs/PRIVACY_AND_DATA_HANDLING.md)
- [Public release process](docs/PUBLIC_RELEASE_PROCESS.md)

Public participation, package publication and repository visibility remain inactive until every Ready-to-Open gate is verified against one frozen candidate and separately approved.

---

## License

MIT
