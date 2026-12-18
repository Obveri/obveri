# Public Alpha Readiness Plan

**Status:** Approved for local implementation and verification
**Baseline:** `89b3ae7a01dc10cf1c75bf71d63bfc9e830fd844`
**Implementation branch:** `feat/public-alpha-readiness`
**Implementation owner:** one writer in the implementation worktree
**Independent workers:** read-only investigation/review only

## Objective

Prepare Obveri for a safe public-source preview and a supported Windows trusted-user public runtime alpha without opening, publishing, deploying, or activating public intake.

The work ends with a reviewed **Ready to Open** evidence package. The final visibility and publication actions remain separate human-authority gates.

## Approved release lanes

### Lane A — public-source preview

A clean public snapshot may be opened only after source-history hygiene, governance, security reporting, privacy/data handling, contribution workflow, CI, branding, and known-limitations gates pass.

### Lane B — Windows public runtime alpha

Runtime/package publication additionally requires deterministic closure and interrupt behavior, process containment at creation, hardened local pipe authorization and deadlines, packaged-artifact verification, clean installation evidence, and the frozen dogfood evaluator returning `GO` without exclusions.

## In scope

1. Reproduce and fix Node/browser descendant shutdown verification.
2. Reproduce and fix PTY/console Ctrl+C handling.
3. Remove the post-creation Job-assignment crash window with atomic Job membership at process creation.
4. Replace or wrap prototype `AF_PIPE` transport with explicit Windows named-pipe security, peer identity/authorization, remote rejection, and bounded I/O/shutdown behavior.
5. Add public governance, security, support, privacy/data inventory, compatibility, issue, and pull-request contracts.
6. Add complete PR/release CI, installed-artifact tests, checksums, SBOM/provenance generation, and safe publication rehearsal.
7. Add clean public-export verification for secrets, PII, retired identities, unexpected files, and release metadata.
8. Verify package and Hermes Skill install, update, replacement, and uninstall behavior from exact artifacts.
9. Run the frozen Windows dogfood campaign and independent review against a frozen candidate.
10. Produce the final Ready-to-Open checklist and evidence digest.

## Explicit non-goals

- No production deployment or custom-domain/DNS change.
- No repository visibility change.
- No PyPI, GitHub Release, tag push, Skill Hub publication, or public invite activation.
- No production/customer/deployment authority.
- No claim of hostile-account isolation.
- No macOS/Linux managed lifecycle claim in this release lane.
- No hidden telemetry or automatic evidence upload.

## Engineering rules

- Test-first for every behavior change: RED → GREEN → refactor.
- Root-cause investigation before every bug fix.
- Fail closed when process identity, containment, peer identity, authorization, storage, or shutdown evidence is ambiguous.
- No secrets in argv, logs, fixtures, receipts, documentation, or release artifacts.
- One writer per worktree. Reviewers do not edit the implementation workspace.
- No push, deploy, schema/data mutation, production action, or public publication without a separate decision.

## Acceptance gates

### Runtime

- Exactly one valid terminal event per run.
- No traceback/assertion leakage on direct console, ConPTY, or MSYS PTY interrupt paths.
- Interrupt wrapper exit code `130`; verified cleanup and no descendant/port residue.
- Node/browser process-tree run closes without `SHUTDOWN_UNVERIFIED_*`.
- Job membership is established by `CreateProcessW` itself, not a later assignment step.
- Crash-injection tests prove no executable or suspended process can remain outside broker-owned containment.

### IPC

- Explicit current-user/System DACL.
- Remote named-pipe clients rejected.
- Peer token SID is verified against the authorized principal.
- Authenticated same-user requests require an authorized role/capability.
- Connect/auth/read/write/shutdown operations are bounded and cancellable.
- Slow, partial, malformed, duplicate-key, oversized, substituted-credential, unauthorized-role, remote, and wrong-user requests fail closed without dispatch.

### Distribution and OSS operations

- All PRs to protected `main` run the complete matrix and package gates.
- Wheel and sdist are install-tested; source-distributed Skill installer is exercised from the artifact.
- Release bytes are promoted, not rebuilt independently; hashes, SBOM, and provenance are generated.
- Public metadata, URLs, support tiers, known limitations, security reporting, privacy, retention, deletion, and redaction guidance are accurate.
- Clean public export contains only Obveri identity and reviewed files; no secrets, PII, private paths, retired identities, or private engineering artifacts.
- `uv tool install`/`pipx` package flow and `hermes skills install` Skill flow are explicitly separate and jointly verified.

### Evidence

- Full supported test suite passes from a clean environment.
- Windows 10, Windows 11, and `windows-latest` evidence is recorded where available; unavailable native environments remain explicit blockers, not inferred passes.
- Frozen dogfood campaign has at least 50 initialized runs across at least five active days and satisfies every `docs/DOGFOOD_RUNBOOK.md` GO gate without exclusions.
- Independent review approves the same frozen candidate digest.

## Final stop boundary

The readiness work stops before these actions:

1. changing repository visibility;
2. pushing a release tag or publishing release artifacts;
3. publishing the Hermes Skill to a public registry;
4. connecting `obveri.com` or deploying the production site;
5. activating a real invite/application intake channel.

The Ready-to-Open package must identify each final action, exact artifact/digest, rollback, and residual risk for human approval.
