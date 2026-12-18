# System Documentation Contract

## Purpose

This contract defines the minimum evidence package a planning workflow needs before a greenfield build can move from intake to decomposition. It does not make Obveri a requirements engine: Obveri **does not certify completeness**, consistency or product correctness.

## Mandatory specification set

Every applicable item must be versioned, reviewable and owned by a named human decision owner:

1. product goals, non-goals, users and measurable outcomes;
2. user journeys, error states and acceptance criteria;
3. system context, component boundaries and dependency graph;
4. API, event and compatibility contracts, including error semantics;
5. data model, tenant/isolation rules, migrations, retention and deletion;
6. identity, authorization, privacy, secrets and threat model;
7. availability, latency, capacity, accessibility and other NFRs;
8. observability, recovery, rollback and failure handling;
9. test strategy, release gates and evidence retention;
10. runtime/platform constraints, local services and requested ports;
11. deployment boundary and explicit actions requiring human approval.

“Not applicable” is a decision and needs an owner plus rationale; absence is not equivalent to not applicable.

## Document inventory

For each document record:

| Field | Requirement |
|---|---|
| `path` | Stable repository-relative reference |
| `revision` | Frozen revision or content digest |
| `owner` | Human or accountable team |
| `reviewer` | Independent reviewer where required |
| `approved` | Explicit Boolean, never inferred |
| `supersedes` | Prior revision, if any |
| `requirements` | Stable requirement IDs introduced or changed |

Do not put credentials, tokens, customer data or production secrets in the inventory.

## Requirement and acceptance contract

Each release-relevant requirement needs:

- a stable requirement ID;
- source document and revision;
- decision owner;
- affected component/workstream;
- acceptance evidence class;
- negative and failure-path behavior;
- security/privacy implications;
- current state: `approved`, `blocked`, `superseded` or `not-applicable`.

A requirement cannot enter implementation merely because prose exists. It must have an owner and a verifiable acceptance condition.

## Decision register

Every contradiction, assumption and **unresolved decision** receives a stable decision ID with:

- question and alternatives;
- affected requirements and components;
- risk of proceeding;
- owner and deadline;
- resolution and approving human;
- source revisions invalidated by the decision.

Security, identity, tenant isolation, destructive schema, production effects and irreversible data decisions are fail-closed: unresolved means the affected workstream is `BLOCK`.

## Completeness gate

A planning/review workflow may declare the input package ready only when:

- every mandatory item is present or explicitly not applicable;
- all release-critical requirements have stable IDs and owners;
- cross-document terms and interface contracts agree;
- unresolved decisions are either resolved or isolate only explicitly deferred work;
- each requirement maps to at least one planned task and one acceptance-evidence class;
- production/deployment exclusions are explicit;
- document revisions are frozen in the build manifest.

Obveri can protect the resource scope after these declarations exist. It does not certify completeness, derive the requirements map or approve product decisions.

## Change control after freeze

When an approved document changes:

1. issue a new revision/digest;
2. identify invalidated requirements, tasks, candidates and evidence;
3. stop affected workstreams;
4. update the decision and traceability records;
5. freeze new candidates;
6. run fresh admission and external verification.

Prior test or review evidence must not be silently carried to a candidate derived from a changed specification.
