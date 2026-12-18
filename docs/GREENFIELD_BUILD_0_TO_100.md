# Greenfield Build 0 → 100

## Purpose

This playbook defines how a team can turn an initial request into **complete system documentation** with human approval and carry a greenfield software build from intake through verified local closeout while using Obveri as the resource-continuity control plane. If the initial plan is incomplete, the agent workflow must run the interactive plan-readiness protocol before Phase 0.

**Obveri is not the coding agent.** It does not turn specifications into code, decide product requirements, prove that tests are correct, or authorize deployment. Planning agents, coding agents, review tools and CI perform those jobs. Obveri protects the project/worktree/candidate/port/process boundary around that work and supplies durable evidence for admission, handoff and local cleanup.

This is an immediately usable **operator playbook over current commands**, not a claim that Obveri already provides an autonomous build orchestrator. In particular, test/artifact attestation is not implemented, authenticated owner adoption is not implemented, and production deployment is outside this workflow.

## What “0 → 100” means

`0` begins only after the decision owner has approved the plan-readiness record and no implementation work has started. `100` ends when the local implementation scope has been verified, reviewed and closed out with its resources accounted for. It does **not** mean automatic production deployment.

```text
Pre-0 Interactive clarification and plan-readiness approval
0   Intake and authority
10  Specification completeness
20  Architecture and acceptance map
30  Repository and evidence baseline
40  Workstream/resource allocation
50  Obveri admission preflight
60  Isolated implementation
70  Verification and review
80  Integration
90  Release-candidate evidence
100 Verified closeout
```

Every phase produces evidence. Missing, stale, malformed or conflicting evidence produces `BLOCK`; it never becomes an implicit pass.

## Responsibility split

| Concern | Responsible system | Obveri responsibility today |
|---|---|---|
| Product intent and requirements | Human decision owner + planning agent | Records no product authority |
| Architecture and task decomposition | Architecture/planning workflow | Protects worktree/candidate/resource scope once declared |
| Code generation and edits | Coding agent | Does not write or judge code |
| Unit/integration/security tests | Test runners, reviewers and CI | Does not currently attest test results or artifacts |
| Local process lifecycle on Windows | Obveri broker for explicitly integrated low-risk commands | Start/status/closeout with current alpha limits |
| Unknown local processes | OS observation + human investigation | Blocks collision; never kills or adopts them |
| Deploy, rollback, schema or production mutation | Separate human-authority workflow | Observe-only; no authorization |

## Required input package

The intake package is considered complete only when every applicable item is present, versioned and approved:

- product goals, non-goals and decision owner;
- user journeys and acceptance criteria;
- system context, component boundaries and dependency map;
- API/event contracts and error semantics;
- data model, migration and retention decisions;
- identity, authorization, tenant/isolation and secret boundaries;
- failure, recovery, rollback and observability requirements;
- UX states for loading, empty, blocked, degraded and error paths;
- test strategy and release gates;
- platform, runtime, local services and requested ports;
- approved Tech Stack decision with considered alternatives and trade-offs;
- for visual or customer-facing work, approved reference images, Mockup or equivalent experience evidence plus observable acceptance checks;
- explicit production/deployment exclusions for the build session.

A document being present is not proof that it is consistent. The agent workflow must ask the user about material gaps, resolve contradictions and obtain human approval before Phase 0. The core Obveri CLI does not conduct that conversation or certify documentation completeness.

## Build manifest

Create one build manifest before allocating agents. Start from [`../examples/greenfield_build_manifest.example.json`](../examples/greenfield_build_manifest.example.json).

The manifest is an operator contract, not a new Obveri CLI input format. Current `obveri` and `obveri-broker` commands do not parse it automatically. Its purpose is to make scope explicit and give adapters a stable future integration target.

The manifest must contain:

- immutable specification references and review state;
- repository and baseline identity;
- one absolute worktree per write owner;
- candidate state and deterministic snapshot recipe per workstream, with SHA-256 required only after freeze;
- declared ports and local-only resource paths;
- agent/session labels as metadata, never as independent authority;
- requirement-to-workstream/test traceability and the decision log;
- one evidence record per phase gate, including preflight JSON + exit status, external test/review identity and closeout evidence;
- forbidden effects, including production mutation and unknown-process termination.

Never put tokens, passwords, environment secrets or production credentials in the manifest.

### Companion contracts

The 0 → 100 flow is split into reviewable contracts:

- [`SYSTEM_DOCUMENTATION_CONTRACT.md`](SYSTEM_DOCUMENTATION_CONTRACT.md) defines the mandatory specification set and decision freeze;
- [`PLAN_READINESS_QUESTION_PROTOCOL.md`](PLAN_READINESS_QUESTION_PROTOCOL.md) defines the interactive question register, Tech Stack decision and visual/Mockup approval loop;
- [`../schemas/plan-readiness.v1.schema.json`](../schemas/plan-readiness.v1.schema.json) and [`../examples/plan_readiness.example.json`](../examples/plan_readiness.example.json) define its durable operator-contract shape; current CLI does not parse it;
- [`../schemas/greenfield-build-manifest.v1.schema.json`](../schemas/greenfield-build-manifest.v1.schema.json) provides the machine-checkable operator-manifest shape; current CLI does not parse it;
- [`MULTI_AGENT_HANDOFF_PROTOCOL.md`](MULTI_AGENT_HANDOFF_PROTOCOL.md) defines current-alpha handoff, stale-agent fencing and indeterminate-request handling;
- [`EVIDENCE_TRACEABILITY_MODEL.md`](EVIDENCE_TRACEABILITY_MODEL.md) defines requirement-to-candidate-to-evidence links and assurance classes;
- [`DOGFOOD_RUNBOOK.md`](DOGFOOD_RUNBOOK.md) defines the bounded procedure for developing Obveri under Obveri evidence.

These documents intentionally separate current enforceable capability from future orchestration targets.

## Phase gates

### Pre-Phase 0 — Interactive plan readiness

**Goal:** make the plan match the decision owner's intended outcome before architecture or implementation creates sunk cost.

**Actions**

1. Inspect all retrievable project evidence and separate facts, assumptions and unresolved decisions.
2. Create a question register and ask the user about each material product, constraint, acceptance and risk gap.
3. If the Tech Stack is missing, propose viable options with trade-offs and a recommendation; never choose a consequential stack silently.
4. For visual, game, brand, media or customer-facing work, require a reference image, Mockup or equivalent experience contract. If none exists, propose creating the cheapest useful visual artifact first and obtain approval before implementation.
5. Repeat in short clarification rounds until every blocking question is resolved.
6. Present the consolidated plan, selected Tech Stack, experience evidence and measurable acceptance checks for explicit human approval.

Follow [`PLAN_READINESS_QUESTION_PROTOCOL.md`](PLAN_READINESS_QUESTION_PROTOCOL.md). **Do not begin implementation** while readiness is `blocked-awaiting-answers` or `ready-for-human-review`.

**Gate:** `PASS` only when the readiness record is `approved`, the Tech Stack is approved, the experience contract is approved or explicitly `not-applicable-approved`, and every blocking question is resolved. Any missing or contradictory evidence is `BLOCK`.

**Output:** approved plan-readiness record, question register and decision summary.

### Phase 0 — Intake

**Goal:** establish who can decide, what is being built and what effects are forbidden.

**Required evidence**

- named human decision owner;
- approved plan-readiness record;
- approved scope and non-goals;
- repository destination and visibility;
- explicit statement that deploy/schema/production actions are excluded unless separately approved;
- source documents are readable and versioned.

**Gate**

- `PASS`: authority and scope are explicit.
- `BLOCK`: decision owner, repository, data boundary or prohibited effects are ambiguous.

**Output:** intake receipt and document inventory.

### Phase 10 — Specification completeness

**Goal:** turn the document set into a contradiction-free implementation contract.

**Actions**

1. Verify the approved plan-readiness record still matches the source request and references.
2. Inventory every requirement and acceptance criterion.
3. Map each requirement to an owner, component and test class.
4. Record contradictions, unknowns and decisions.
5. Stop and reopen interactive clarification on unresolved product, visual, Tech Stack, security, identity, schema or production-impact questions.

**Gate:** no release-critical requirement remains unowned or contradictory.

**Output:** requirements traceability matrix and decision log.

### Phase 20 — Architecture and acceptance map

**Goal:** define buildable modules and dependency order.

**Actions**

- define component/API/data boundaries;
- identify work that can proceed in parallel;
- assign acceptance tests and integration contracts;
- define local runtime dependencies and ports;
- define rollback/recovery behavior before implementation.

**Gate:** each workstream has bounded files, inputs, outputs, tests and dependencies.

**Output:** implementation plan, dependency graph and acceptance map.

### Phase 30 — Repository and evidence baseline

**Goal:** create a reproducible starting point.

**Actions**

1. Confirm the authoritative repository and default branch.
2. Record the clean baseline commit.
3. Create a dedicated worktree/branch per write owner.
4. Compute a candidate SHA-256 from a frozen candidate identity. A branch name alone is not a candidate.
5. Choose one explicit local registry path shared by cooperating brokers.
6. Keep registry, broker state and receipts on a local filesystem.

For a clean Git baseline, a caller may hash a canonical statement such as `git:<full-commit-sha>`. For dirty or generated inputs, first freeze a deterministic snapshot that includes untracked build inputs, then hash that snapshot. Do not claim exact candidate identity from a partial diff.

**Gate:** baseline, candidate digest, worktrees and local evidence paths are explicit.

**Output:** completed build manifest.

### Phase 40 — Workstream and resource allocation

**Goal:** give each agent one write lane and non-overlapping local resources.

**Rules**

- one implementation owner per worktree;
- reviewers are read-only or use a separate review checkout;
- declare every port before a persistent process is started;
- do not share mutable state directories between mutually hostile agents;
- all lifecycle commands use absolute executables and argument arrays;
- argv and paths contain no secrets.

**Gate:** no worktree has multiple writers and no requested resource is undeclared.

**Output:** workstream/resource table.

### Phase 50 — Obveri admission preflight

**Goal:** block stale worktree, candidate and port conflicts before execution.

First discover current commands instead of guessing flags:

```bash
obveri --version
obveri --help
```

In a reviewed source checkout, use `uv run obveri`.

Example:

```bash
uv run obveri --registry "C:/Obveri/new-system/resources.sqlite" preflight \
  --project "C:/work/new-system" \
  --worktree "C:/work/new-system-backend" \
  --candidate "<64-character-sha256>" \
  --port 8000
```

Opening the registry can durably initialize missing storage or migrate verified v1 storage to v2. The path, write authorization and recovery plan must therefore be explicit.

**Gate**

- exit `0` and `allowed: true`: no known admission blocker in the requested scope;
- exit `2` or `allowed: false`: `BLOCK`; preserve blocker codes;
- exit `1`: usage/runtime failure; do not reinterpret it as clear;
- unknown listener: `BLOCK`; investigate without killing or adopting it.

An `ALLOW` result is not ownership proof, test proof, implementation approval or deployment authority.

**Output:** captured preflight JSON and exit status for each workstream.

### Phase 60 — Isolated implementation

**Goal:** let coding agents implement bounded tasks without crossing authority or resource lanes.

**Actions**

- coding agents follow the approved plan and tests;
- each agent writes only in its assigned worktree;
- use broker lifecycle only for explicitly approved low-risk local Windows commands;
- re-run admission when candidate/worktree/port scope changes;
- reconcile `REQUEST_INDETERMINATE` before retrying any broker mutation;
- record deviations from specification as decisions, not silent edits.

Obveri protects local lifecycle continuity; it does not replace TDD, code review or source control.

**Gate:** task acceptance checks pass and no unresolved Obveri blocker exists.

**Output:** bounded code changes, test output and current resource evidence.

### Phase 70 — Verification and independent review

**Goal:** prove the candidate satisfies its specified gates without overstating Obveri receipts.

**Actions**

1. Run unit, integration, security and platform checks required by the manifest.
2. Freeze the exact candidate under review.
3. Run an independent review against that frozen identity.
4. Re-run tests after any correction.
5. Keep test/artifact hashes as external build evidence.

**Current limitation:** test/artifact attestation is not implemented in Obveri. A cleanup receipt proves bounded local lifecycle evidence; it does not prove that a test ran, passed, or tested the same artifact.

**Gate:** the external verification system reports pass for the frozen candidate and all review blockers are resolved.

**Output:** test report, review result and candidate checksum.

### Phase 80 — Integration

**Goal:** integrate independently built workstreams in dependency order.

**Actions**

- use a dedicated integration worktree;
- preflight its project/worktree/candidate/ports before starting services;
- merge only reviewed candidates;
- execute contract and end-to-end tests;
- block on schema, API or provenance conflicts;
- never reuse a workstream's `ALLOW` as an integration admission result.

**Gate:** integrated candidate passes its own admission and external test/review gates.

**Output:** integration candidate and evidence bundle.

### Phase 90 — Release-candidate evidence

**Goal:** prepare a decision package without deploying it.

The package contains:

- exact source revision and candidate digest;
- requirements traceability status;
- external test and review evidence;
- known limits and residual risks;
- migration/rollback plan where applicable;
- Obveri runtime/cleanup evidence for local resources;
- explicit list of actions that still require human authority.

Production mutation remains a separate human-authority gate. No `ALLOW`, receipt, test pass or reviewer output authorizes deploy, rollback, restart, schema mutation or production data changes.

**Gate:** decision package is complete and identifies its assurance boundaries honestly.

**Output:** release-candidate decision card.

### Phase 100 — Verified closeout

**Goal:** close local build resources and leave a durable handoff.

**Actions**

1. Ask the broker to close only exact broker-owned resources when explicitly authorized.
2. Verify status, containment, root PID, descendants and declared ports.
3. Validate cleanup receipt and registry bindings.
4. Preserve `CLEANUP_BLOCKED`, `MISMATCH`, `UNREACHABLE` or indeterminate outcomes; do not report success.
5. Archive the build manifest, test/review evidence and handoff.
6. Remove worktrees only after independent repository checks and dependency-link safety checks.

“Stop requested” is not cleanup complete.

**Gate:** every owned local resource is evidenced as closed or explicitly carried forward as a blocker with retained authority.

**Output:** a closeout decision package containing either a verified closed receipt or explicit blocked-handoff evidence, plus the successor handoff.

## Handoff contract

A successor receives:

- build manifest and specification references;
- exact repository/worktree/candidate identities;
- current Obveri lease IDs and states;
- preflight/status/closeout evidence;
- unresolved blockers and request IDs;
- external test/review evidence with its own stated authority;
- explicit next permitted action.

Conversation history is context only. It cannot replace durable evidence or grant ownership.

## Dogfood loop for Obveri development

When changing Obveri itself:

1. run Obveri preflight against the Obveri project/worktree before edits;
2. record the registry path, candidate SHA-256, JSON result and exit status;
3. implement in one write lane;
4. run focused and full verification;
5. recompute the candidate after changes;
6. repeat preflight for any changed resource scope;
7. perform independent checksum-bound review;
8. verify local resources are closed before reporting completion.

This is dogfood evidence, not proof that every 0 → 100 phase is automatically enforced.

## Current gap map

| Needed for automatic 0 → 100 orchestration | Current status |
|---|---|
| Build-manifest parser and validator | JSON Schema + example exist; current CLI parser/enforcement is not implemented |
| Specification completeness engine | Outside Obveri |
| Task/worktree allocator | Outside Obveri |
| Automatic adapter hooks for all agents | Planned; skill is advisory |
| Test/artifact attestation | Not implemented |
| Authenticated agent-role/adoption flow | Not implemented |
| CI/remote-runner adapters | Not implemented |
| macOS/Linux lifecycle containment | Not implemented |
| Deploy policy and enforcement | Not implemented; separate authority required |
| Windows local preflight and narrow broker lifecycle | Implemented alpha |

## Definition of done

A greenfield build may be called locally complete only when:

- [ ] approved requirements map to implementation and external tests;
- [ ] repository, worktree and candidate identities are frozen;
- [ ] every workstream and integration scope passed its own preflight;
- [ ] no unknown listener was killed or adopted;
- [ ] external tests and independent review passed for the frozen candidate;
- [ ] all known limitations and residual risks are recorded;
- [ ] local broker-owned resources have verified closeout evidence;
- [ ] unresolved or indeterminate resources remain visibly blocked;
- [ ] successor handoff is durable;
- [ ] no production action is implied or performed without separate human approval.
