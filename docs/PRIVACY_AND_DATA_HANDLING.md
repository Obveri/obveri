# Privacy and Data Handling

Obveri is local-first. The current code has no telemetry, analytics, crash upload, hosted account, or automatic evidence upload. The public website source contains no live submission channel.

## Data stored locally

Depending on the command and platform, Obveri may store or observe:

- project and worktree paths;
- caller-supplied actor/session labels and candidate digest;
- lease IDs, lifecycle state, generations, timestamps, host/boot/process identity evidence, executable paths, declared ports, observations, audit events, and cleanup receipts;
- SHA-256 command digests, not plaintext commands;
- ownership-token verifiers, not plaintext ownership tokens;
- Windows broker request-journal and DPAPI-protected local credential material.

The exact SQLite schema and receipt contracts are part of the repository. Actor/session labels are caller-supplied metadata and may become personal data if an integrator puts names or account identifiers into them.

## Data not intended for Obveri

Do not provide production credentials, API keys, customer data, health/financial data, message contents, source secrets, raw commands containing secrets, or deployment authority. Obveri does not sanitize arbitrary child-process behavior or make unsafe input safe.

## Location and network behavior

Operational state is stored in the caller-selected local state directory. The Windows alpha uses a local Named Pipe and rejects remote pipe clients. Obveri does not transmit registry or evidence data to the project maintainers. Package managers, GitHub, operating-system tools, and child programs have their own network and privacy behavior outside Obveri's control.

## Retention

Obveri retains registry, audit, request-journal, control, and receipt data needed to prove ownership and cleanup. The current alpha does not promise automatic retention expiry or compaction for all records. Integrators must define a retention period appropriate to their environment without deleting evidence that is still required for live authority, audit continuity, a security investigation, or a frozen review.

## Deletion

Use documented lifecycle closeout before deleting local state. Deleting a database, broker credential, receipt, or worktree is not proof that owned processes and ports were cleaned up. Back up evidence required for an active incident or release review, then remove the caller-selected state directory using normal OS controls only after authority and cleanup are verified.

The project cannot delete local copies it never receives. Removing a GitHub issue or artifact follows GitHub's policies and requires maintainer action.

## Sharing and redaction

Before sharing logs, screenshots, issues, receipts, databases, or evidence:

- redact usernames, hostnames, private paths, lease/session/actor labels, process command context, ports when sensitive, and personal data;
- never share plaintext tokens, DPAPI material, broker keys, ownership tokens, production logs, or credentials;
- replace real values with synthetic fixtures while preserving the minimal structure needed to reproduce a problem;
- review image metadata and archive contents as well as visible text.

A suspected exposure must be reported privately under `SECURITY.md`.

## Integrator responsibilities

Integrators are responsible for lawful purpose, data minimization, notice, access control, retention, deletion, backups, incident handling, and any rights requests in their environment. Adding telemetry, remote storage, account identity, or automatic upload requires a separately approved design and an updated privacy contract before implementation.
