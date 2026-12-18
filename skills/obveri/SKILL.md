---
name: obveri
description: Safely inspect Obveri resources and run interactive Greenfield plan-readiness clarification without overstating authority or platform support.
version: 1.3.0
author: Obveri contributors
license: MIT
metadata:
  hermes:
    tags: [obveri, resource-continuity, plan-readiness, safety, evidence]
    category: software-development
    requires_toolsets: [terminal]
---

# Obveri

## Overview

Use Obveri to inspect resource evidence, evaluate admission conflicts, and—only within the supported Windows alpha boundary—operate broker-managed local resources. Installing this skill does not install the Obveri Python package.

<!-- shared-workflow:start -->
## When to Use

Use this workflow for:

- `list`, `inspect`, or `preflight` query/admission operations;
- setup and evidence diagnosis;
- incomplete product requests and Greenfield plan review;
- Tech Stack selection and Mockup or reference readiness;
- explicitly requested Windows broker `serve`, `start`, `status`, or `closeout` operations.
- explicitly requested low-risk `obveri run -- <direct.exe>` orchestration.

Do not use it to infer ownership from a PID, kill an unknown process, mutate production, bypass blocked evidence, or claim lifecycle support on macOS/Linux.

## Procedure

1. **Classify the request before acting.** Separate query/admission work from lifecycle mutation. Start or close out a resource only when the user explicitly requests that local action; otherwise do not request a lifecycle mutation. Completion criterion: the intended operation and every durable-write boundary are explicit.

2. **Discover the authorized installation.** Do not assume a checkout path. Inspect `obveri --version`, `obveri --help`, and, when lifecycle work is requested, `obveri-broker --help`. A launcher path is not proof that the package is usable: if it exits with `ModuleNotFoundError`, another import failure or a broken console-entry-point error, treat that launcher as unavailable. Capture the failure and, in a reviewed source checkout, verify the fallback with `uv run`; do not silently repair a shared/global Python environment. Completion criterion: the exact executable and supported command execute successfully, not merely exist on `PATH`.

3. **Run readiness diagnosis before durable state.** Run `obveri doctor` with the intended absolute local registry, broker state and receipt paths before opening or creating them. Preserve its structured report and exit status. `PASS` and documented `WARN` checks may continue within their stated boundary; exit `2`, any `BLOCK`, malformed output or an unavailable probe stops the workflow. The Windows broker repeats this policy internally before every lifecycle start under `broker-start-readiness-v1`; callers cannot substitute a report or bypass `READINESS_BLOCKED`. Completion criterion: one current doctor report covers the exact selected paths with no blocker, and any successful broker start returns sanitized readiness evidence bound to the lease and candidate.

4. **Prefer query/admission evidence first, but account for registry writes.** Use `obveri` for `list`, `inspect`, and `preflight`. These commands do not expose lifecycle mutations, but opening storage can durably initialize a missing registry or migrate verified v1 storage to v2; they are not zero-write operations. Confirm the registry path, authorization for those storage effects, and a recovery/backup plan before opening missing or pre-v2 storage. If any persistent write is forbidden, stop instead of running the CLI. Pass the intended registry explicitly and use structured JSON output as the record. Interpret exit status `0` as success/allowed, `2` as blocked/rejected, and `1` as usage/runtime failure. A preflight `ALLOW` is only an admission result; it is never ownership proof, cleanup proof, or deployment authorization. Completion criterion: the result, exit status, registry, storage-write authorization, and relevant scope are captured together.

5. **Gate broker lifecycle operations.** `obveri-broker` lifecycle management is a trusted-user Windows alpha. Before `serve`, `start`, `status`, or `closeout`, verify all of the following:
   - the host is Windows;
   - registry, state, and receipt paths are on a local filesystem, not a synced/network folder;
   - the command uses an absolute executable path and argument-array payload;
   - the work is low-risk and local;
   - argv contains no secrets or production credentials;
   - no deployment authority or production mutation is implied;
   - mutually hostile agents are not sharing the same Windows account.

   Caller-declared `risk_class`, same-user shared broker credentials, and current actor labels are not OS-principal authorization. macOS and Linux currently provide read-only observation only, not managed start/status/closeout. Completion criterion: every gate is evidenced; otherwise stop fail-closed.

6. **Prefer the bounded run wrapper for one command.** For an authorized local Windows command in a Git worktree, use `obveri run [options] -- <direct.exe> [args...]`; the literal `--` is mandatory. The explicit options include `--registry`, `--runtime-root`, `--result-jsonl`, repeatable `--port`, `--cleanup-observe-seconds`, actor/session and dogfood metadata. This is a bounded orchestration surface, not authority to issue arbitrary direct broker mutations. Preserve the PID locator and JSONL. Do not substitute a shell script or infer cleanup from console text. Ctrl+C is successful only with the verified interrupted terminal. For a release dogfood decision, follow `docs/DOGFOOD_RUNBOOK.md` and use the read-only `scripts/evaluate_run_dogfood.py`; never edit the frozen denominator. Completion criterion: terminal JSONL, receipt and wrapper status agree.

7. **Preserve request replay semantics.** Reuse a request ID only for an exact network retry of the same operation and identical payload. Use a new request ID after correcting a durably replayed failure. Treat `REQUEST_INDETERMINATE` as an unknown-effect outcome: inspect durable status/evidence before any retry and never assume that no side effect occurred. Completion criterion: retry identity matches the recorded operation exactly or a fresh ID is used after reconciliation.

8. **Verify postconditions from current evidence.** Confirm lifecycle state with broker status, registry evidence, and cleanup receipts. “Stop requested” is not cleanup complete. Process tree, declared ports, candidate binding, generation, and receipt integrity must agree before reporting closure. Completion criterion: the authoritative evidence supports the claim being reported.

## Greenfield plan readiness and build workflow

For an incomplete request, first use the clarification loop to produce complete, human-approved system documentation. Then use Obveri as the resource-continuity layer around planning and coding agents. Obveri does not turn specifications into code, authenticate approval identity, or replace architecture, TDD, review, CI or source control.

Before implementation begins:

1. inspect retrievable evidence, separate facts from assumptions and create a **question register** for every material gap;
2. **ask the user** concise high-impact questions until product outcome, users, journey, constraints, non-goals and observable acceptance checks are complete;
3. when the **Tech Stack** is missing or consequential, offer viable options with business/experience trade-offs and one recommendation; do not choose silently unless the user explicitly delegates the decision;
4. for visual, game, brand, media or customer-facing work, require a **reference image**, approved Mockup or equivalent experience contract. If none exists, propose the **cheapest useful artifact** that answers the risky questions—a moodboard, wireframe, high-fidelity Mockup, one-frame art target, 3D greybox or motion test first, then obtain **human approval**;
5. **do not begin implementation** while a blocking question is open, the Tech Stack is unapproved, or applicable visual/experience evidence is missing. A non-visual exception requires the decision owner's explicit `not-applicable` approval and rationale;
6. present one consolidated readiness summary and record explicit human approval before treating the plan as complete; if an answer creates a contradiction, reopen clarification instead of guessing;
7. require an approved specification inventory, decision owner, acceptance map and explicit non-goals;
8. create a build manifest that assigns one write owner per absolute worktree, a frozen candidate SHA-256, declared ports, local registry/state/receipt paths, external verification gates and forbidden effects. **Write ownership includes every child, fork and helper agent:** a parent remains the coordinator, not a single writer, if a delegated child edits the same worktree. Keep helpers read-only or give each writer a separate worktree and integration gate;
9. run a separate preflight for every workstream and again for the integration candidate;
10. preserve JSON results and exit status, and treat every blocker or runtime failure as `BLOCK`;
11. use current broker lifecycle only for explicitly requested low-risk local Windows commands;
12. keep tests, artifact hashes and independent review as external evidence because test/artifact attestation is not implemented;
13. require verified closeout and a durable successor handoff; never treat a stop request as cleanup proof.

The clarification loop is documented in `docs/PLAN_READINESS_QUESTION_PROTOCOL.md`; the complete operator flow is documented in `docs/GREENFIELD_BUILD_0_TO_100.md` in an authorized Obveri source checkout. Those playbooks, schemas and examples are operator contracts, not inputs currently parsed by the CLI. Production mutation and deployment remain separate human-authority gates.

## Safety Contract

- Fail closed when ownership, runtime identity, registry state, or receipt evidence is missing, malformed, stale, or conflicting.
- Obveri must never kill an unknown listener or adopt an unproven resource.
- Production resources remain observe-only; production mutation, deploy, rollback, restart, schema action, or policy override requires separate human authority and is outside this skill.
- Do not infer safety from conversation history, PID alone, a successful subprocess launch, or preflight `ALLOW`.
- Never print, persist, or place raw tokens and secrets in commands, JSON payloads, logs, or chat.
- Keep current alpha limits visible: no TTL/adoption flow, no OS-principal role authorization, and no test/artifact-attestation claim.

## Common Pitfalls

1. **Treating the skill as the package.** The skill teaches the workflow; it does not install `obveri` or `obveri-broker`.
2. **Guessing flags from future architecture.** Use current CLI help and shipped docs; target-phase designs are not implemented commands.
3. **Retrying after uncertainty.** Reconcile `REQUEST_INDETERMINATE` first or duplicate effects may occur.
4. **Equating process exit with cleanup.** Descendants, ports, registry state, or receipt publication may still be unresolved.
5. **Broadening platform claims.** Read-only observation on macOS/Linux is not lifecycle containment.

## Verification Checklist

- [ ] Requested registry/state/receipt paths are explicit and local
- [ ] `obveri doctor` report covers those exact paths with no `BLOCK`
- [ ] Query versus mutation boundary is explicit
- [ ] Current CLI help confirms the command and flags
- [ ] Unknown or unavailable evidence remains blocked
- [ ] Request-ID behavior is correct for retries
- [ ] Status and receipts prove any lifecycle claim
- [ ] No secret, production mutation, deploy, or unsupported platform claim was introduced
<!-- shared-workflow:end -->
