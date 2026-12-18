# Contributing to Obveri

Thank you for helping build Obveri. The project values small, reviewable changes backed by executable evidence. Safety claims must be narrower than the evidence that supports them.

## Before starting

1. Read `README.md`, `docs/PUBLIC_ALPHA_READINESS_PLAN.md`, and the architecture document related to your change.
2. Search existing issues and pull requests before opening a duplicate.
3. For a security concern, follow `SECURITY.md`; do not open a public issue.
4. Discuss large features, compatibility breaks, data migrations, new dependencies, or trust-boundary changes before implementation.

Obveri's public alpha is not production authority. Contributions must not add deployment credentials, customer integrations, hidden telemetry, remote execution, or permissive fallbacks without an approved design and explicit security review.

## Development setup

Required: Git, Python 3.11 or newer, and `uv`.

```bash
git clone https://github.com/obveri/obveri.git
cd obveri
uv sync --locked --python 3.11
uv lock --check
uv run --no-sync python -m compileall -q src tests
uv run --no-sync python -m unittest discover -s tests -v
```

Windows broker and lifecycle tests require Windows 10/Server 2016 or newer. Platform-specific evidence must be collected on the platform being claimed; mocks and hosted CI do not replace native acceptance.

## Change workflow

1. Create a focused branch from the current reviewed base.
2. For every behavior change or bug fix, write one failing test first and run it to prove the expected RED failure.
3. Implement the smallest change that makes the test pass, then refactor while tests remain green.
4. Run the focused test, the full suite, compile check, lock check, and any platform or artifact gate affected by the change.
5. Compute and record the candidate digest only after the candidate is frozen:

```bash
uv run --no-sync python scripts/hash_candidate.py
```

The candidate digest binds review evidence to exact tracked and non-ignored untracked bytes. Any edit after review invalidates that review and requires a new digest.

## Safety and data rules

- Do not commit secrets, credentials, tokens, private keys, broker keys, ownership tokens, DPAPI material, production logs, customer data, personal data, private machine paths, or real registry databases.
- Use synthetic fixtures and redact identifiers from evidence.
- Never weaken fail-closed behavior to make a test pass.
- Do not add shell-string execution, implicit remote access, network telemetry, or automatic uploads.
- Keep commands and secrets out of logs, receipts, exception text, examples, and screenshots.
- Preserve current non-goals and platform limits unless a separately reviewed proposal changes them.
- New dependencies require license, provenance, maintenance, and security review plus a frozen lock update.

If sensitive material is committed, stop sharing the branch, rotate any affected credential, report it privately, and coordinate history cleanup. Deleting the latest copy is not sufficient because Git history retains it.

## Documentation and compatibility

Update user-facing documentation and `CHANGELOG.md` when behavior, compatibility, risk, installation, support, or CLI output changes. Claims must distinguish implemented behavior, tested evidence, planned work, and residual limits.

Schema, storage, receipt, authentication, CLI, or lifecycle compatibility changes require explicit migration/rollback treatment and regression tests. Obveri must fail closed when identity, authority, storage, evidence, containment, or cleanup is ambiguous.

## Pull requests

A pull request should contain:

- the problem and approved scope;
- explicit non-goals and forbidden effects;
- a small, reviewable diff;
- RED and GREEN test evidence for behavior changes;
- full-suite and applicable native-platform results;
- candidate digest and artifact checksums when release behavior is affected;
- security, privacy, compatibility, and rollback notes;
- documentation and changelog updates;
- confirmation that no secret or private-data material is included.

A green CI run is necessary but not sufficient for security-sensitive or release changes. Maintainers may require a frozen-candidate independent review, clean artifact installation, native acceptance, or a public-export audit before merge.

## Review and decision rights

Maintainers decide release scope, compatibility policy, supported platforms, security claims, and whether a contribution is safe to merge. A contribution may be declined when it expands authority, weakens evidence, lacks reproducible verification, or exceeds the current public-alpha boundary—even if its tests pass.

Submitting a pull request does not authorize a release, package publication, deployment, domain change, or repository visibility change.
