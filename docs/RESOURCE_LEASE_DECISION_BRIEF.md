# Obveri Resource Continuity — Architecture Decision Brief

**Status:** Approved architecture — Phase 0 released; Phase 1A registry schema v2 authorized<br>
**Decision owner:** Boss Piao<br>
**Approved:** D1–D5 on 2026-11-09; Phase 1A on 2026-11-09; operational schema v2 migration on 2026-11-10<br>
**Detailed RFC:** [RESOURCE_LEASE_ARCHITECTURE.md](RESOURCE_LEASE_ARCHITECTURE.md)
**Phase 0 Cockpit:** [phase0-cockpit.html](phase0-cockpit.html)

## Executive decision

Proceed with Obveri as a **trust/control plane** for background resource continuity, not as another process manager. The approved target architecture uses one stable per-user Resource Broker, transactional leases, fencing, exact runtime identity, candidate/artifact binding, reconciliation and verified cleanup. Native managers such as systemd, Docker, Kubernetes, CI and workflow engines retain execution control through adapters.

The released Phase 0 and Phase 1A slices prove the lease contract, local SQLite registry, observation/reconciliation, query/admission CLI, fenced ownership, audit-sealed projections and fail-closed migration. The Windows Golden Path alpha adds a narrow trusted-user shared-key broker for low-risk commands with suspended Job Object launch, status heartbeat, verified closeout and cleanup receipts. Actor labels remain caller-supplied and TTL/adoption, broader policy roles, POSIX containment and production-effect enforcement remain future work.

For integrated Windows callers using the Golden Path, the alpha now owns start/register/status/closeout and broker-loss Job cleanup. Resources started outside the broker remain observe-only/unowned, and the alpha never adopts or kills them automatically.

## Non-negotiable safety contract

1. Unknown ownership, reused PID, corrupt state, stale artifact or ambiguous provenance never produces green status.
2. Unknown listeners are detected transiently and blocked when they collide with a requested scope; they are not persisted or killed automatically. Integrated resources can be quarantined after continuity reconciliation.
3. Only exact, contained, policy-approved local resources may be cleaned automatically after expiry.
4. Adoption increments a fencing generation; stale owners lose all control rights.
5. Production resources are observe-only by default and Obveri never becomes a second controller.
6. Git-less projects are supported with deterministic snapshots but receive lower assurance.
7. Stop requested is not cleanup complete; process tree, port and dependent resources must be verified closed.
8. Tokens/secrets are never printed. The registry stores only token verifiers; the broker persists its required live control tokens only as purpose-bound Windows DPAPI ciphertext in singleton state.
9. Target contract: same-user clients are mutually untrusted and OS-derived principal plus broker-owned roles—not payload labels—authorize mutation. **The Windows alpha does not yet satisfy this target:** any same-user process that can use the DPAPI-protected broker credential shares broker authority.
10. Unknown production reach is denied. “Local process” never bypasses production-effect policy.
11. Worktree code cannot become a privileged adapter; adapters are stable-install, digest-allowlisted components.
12. Local receipts are tamper-evident, not administrator-proof, until externally signed or anchored.

## Approved defaults

| Gate | Recommended default | Trade-off if changed |
|---|---|---|
| D2 — Expired local cleanup | Auto-clean **only exact + contained + expired + policy-approved** resources | Disabling is safer operationally but leaves orphan cleanup manual; broadening is unsafe |
| D3 — Dev server TTL | **60 minutes**, renewable and project-configurable | Shorter interrupts work; longer increases stale-resource exposure |
| D4 — First platform | **Windows-first implementation**, cross-platform schema and tests | Cross-platform-first increases scope before proving the incident fix |
| D5 — First integrations | **Generic local shell/process + Hermes**; Docker/CI/Kubernetes later | More adapters now delay core safety proof and expand failure surface |

## What the current system decides automatically

- Whether identity is exact, stale, mismatched, missing or unreachable.
- Whether current candidate, worktree or declared-port scope conflicts with an unresolved lease.
- Whether a resource may be observed, blocked or quarantined without killing an unknown process.
- Whether a Windows Golden Path resource is exact, broker-contained and sufficiently cleaned for closeout.
- Whether closeout must fail because process, descendant or declared-port cleanup is unresolved.

## Target automatic decisions — not implemented yet

- Whether an artifact or test receipt matches the current candidate.
- Whether a resource may be adopted by a new owner under authenticated policy.
- Whether expired resources outside the Windows Golden Path may be cleaned automatically under approved policy.
- Whether assurance may be raised to `attested` using externally verifiable evidence.

## What always requires human authority

- Associating an unknown live process with a lease when ownership cannot be proven.
- Production mutation, restart, rollback, deploy or schema action.
- Overriding cleanup blocked, candidate mismatch, corrupt registry or conflicting provenance.
- Broadening network exposure beyond loopback.
- Enabling a destructive adapter or changing policy beyond the approved contract.

## Implementation sequence after approval

1. **Phase 0 — Contract proof:** schema, SQLite transitions, observe/reconcile, preflight/list/inspect; no automatic kill.
2. **Phase 1 — Safe local ownership:** spawn saga, broker, Job Object/process-group containment, TTL, dual heartbeat, adoption/fencing, verified cleanup.
3. **Phase 2 — Evidence binding:** receipts, candidate/test lineage, worktree/port collision gates and closeout barriers.
4. **Phase 3 — Adapters:** Hermes, Docker/Compose, CI, then observe-only systemd/Kubernetes.
5. **Phase 4 — Attested multi-host:** only after local dogfood proves value.

## Historical approval statement

The following records the scope at that decision point; later Golden Path development superseded the implementation restriction, while deploy and production actions remain separately gated. Boss Piao approved D1–D5 on 2026-11-09 and authorized **TDD Phase 0**. After Phase 0 passed independent review and was released, Boss explicitly authorized proceeding to **Phase 1** on 2026-11-09. Implementation begins with the non-destructive Phase 1A fenced-ownership foundation only. After architecture review identified a downgrade bypass in an initial metadata/schema-v1 draft, Boss explicitly authorized operational SQLite registry schema v2 plus atomic migration on 2026-11-10 while keeping Resource Lease JSON Schema v1 unchanged. Existing v1 leases migrate fail-closed with discarded random verifier plaintext and therefore require a future authenticated recovery/adoption flow before owner mutation. This historical authorization did not include deploy or production action. Any changed gate must update the RFC before implementation.
