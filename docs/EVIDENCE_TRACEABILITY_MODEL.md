# Evidence Traceability Model

## Purpose

A greenfield build needs a durable explanation of how an approved **requirement** became a reviewed candidate and decision package. This model defines the links; it does not claim that current Obveri code stores or attests every link.

## Traceability chain

```text
specification revision
  -> requirement
  -> decision
  -> workstream/task
  -> source baseline
  -> candidate digest
  -> external test/build evidence
  -> independent review
  -> integration candidate
  -> release decision
  -> local resource closeout
```

Every edge records the upstream ID/revision, downstream ID, creator, timestamp, supersession state and evidence location. Missing or stale release-critical edges are `BLOCK`.

## Canonical entities

| Entity | Minimum identity | Authority today |
|---|---|---|
| Specification | path + immutable revision/digest | External document workflow |
| Requirement | stable requirement ID + specification revision | Human/planning workflow |
| Decision | decision ID + approver + affected IDs | Human authority |
| Task/workstream | task ID + owner + dependencies | External orchestrator |
| Candidate | caller-supplied 64-character SHA-256 + documented recipe | Obveri validates shape, not provenance |
| Lease/resource evidence | lease ID + generation + verified registry projection | Obveri current capability |
| Test/build artifact | tool, exact candidate, result digest, environment | **External evidence**; not attested by Obveri |
| Review | reviewer, frozen candidate, findings, verdict | External independent review |
| Release decision | candidate + evidence set + human approval | Separate release authority |
| Closeout | lease/resource state + receipt/evidence | Obveri within current alpha limits |

## Candidate binding

A branch name, path or mutable tag is not a candidate identity. Record:

- baseline revision;
- deterministic snapshot recipe;
- included tracked, untracked and generated build inputs;
- resulting SHA-256;
- exclusions and why they cannot affect the artifact.

The manifest stores this as a structured `candidate_provenance` object: `algorithm`, versioned recipe, explicit `includes`, explicit `excludes` and an immutable `evidence_ref`. The digest remains `null` while `candidate_status` is `placeholder-do-not-use`; a frozen candidate requires a non-placeholder SHA-256.

If the snapshot recipe is partial or non-deterministic, label provenance unavailable and block any claim that tests/review apply to the same candidate.

## Evidence assurance classes

1. **Declared:** caller-supplied metadata, not independently verified.
2. **Observed:** local OS/registry evidence gathered by a documented adapter.
3. **Externally verified:** test, build or review evidence produced by another tool and bound by that tool to a candidate.
4. **Obveri-attested:** only evidence current Obveri explicitly verifies and stores under its documented integrity model.
5. **Human-approved:** decision requiring named human authority.

Never promote evidence between classes by wording alone. In particular, current test/artifact results remain external evidence.

## Invalidation rules

Invalidate downstream evidence when any of these changes:

- specification or requirement revision;
- candidate snapshot or recipe;
- API/data/security contract;
- required test configuration;
- integration dependency candidate;
- reviewer-visible diff after a verdict;
- resource scope relevant to admission.

After invalidation, rerun the appropriate planning, preflight, tests and review gates. Preserve old evidence as superseded; do not rewrite history.

## Minimum release-candidate matrix

For each release-relevant requirement, the decision card identifies:

| Requirement | Decision | Task | Candidate | Test evidence | Review | Residual risk |
|---|---|---|---|---|---|---|

Blank required cells block promotion. Obveri local `ALLOW` or cleanup receipts cannot fill test, review or deployment cells.
