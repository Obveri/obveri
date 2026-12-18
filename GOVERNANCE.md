# Governance

Obveri is currently maintained as a lead-maintainer project. The lead maintainer and release owner is the GitHub account `peawpongston-hub`.

## Roles

- **Contributors** propose issues, designs, documentation, tests, and code through the public contribution workflow.
- **Reviewers** assess a frozen candidate for correctness, security, privacy, compatibility, and evidence quality. Review does not grant publication authority.
- **Maintainers** triage work, review changes, manage repository settings, and keep project claims aligned with evidence.
- **Lead maintainer** makes the final decision when consensus is absent and owns release, security-response, support-scope, and compatibility decisions.

A person must not be the only reviewer of their own security-sensitive or release change. Automation is evidence, not a decision maker.

## Decision process

Routine changes use lazy consensus in a pull request. Maintainers may merge after required checks and review pass. Significant changes require a written proposal before implementation when they alter a trust boundary, persistent schema, public API/CLI, compatibility promise, dependency, telemetry/data flow, supported platform, or release process.

The proposal must state the outcome, scope, non-goals, alternatives, security/privacy impact, migration and rollback, and executable acceptance evidence. The lead maintainer records the final decision. Silence is not approval for changes that expand authority or public claims.

## Release authority

Only the lead maintainer may authorize a release, tag, package publication, Skill registry publication, production deployment, domain/DNS change, or repository visibility change. A merge or green CI run is not release authorization.

A release decision must identify the exact candidate digest and promoted artifacts, verification and independent-review results, residual risks, rollback, supported platforms, and support status. Release bytes are promoted from reviewed artifacts rather than rebuilt independently.

## Security and conduct

Security reports follow `SECURITY.md`. A maintainer with a conflict of interest must recuse from the relevant review or conduct decision. Public launch remains blocked until a verified private conduct-reporting contact and a Code of Conduct are published.

## Changes to governance

Governance changes use the same pull-request process and require explicit approval from the lead maintainer. Material changes are recorded in the changelog. If maintainership changes, repository administration, security advisories, package ownership, domains, and recovery access must be transferred and documented together.
