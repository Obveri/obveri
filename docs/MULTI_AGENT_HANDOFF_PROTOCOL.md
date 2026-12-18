# Multi-Agent Handoff Protocol

## Purpose and current boundary

This protocol keeps project, worktree, candidate and resource evidence coherent when one coding/review agent yields work to another. The current Windows trusted-user alpha does not provide hostile same-user separation, TTL renewal or authenticated adoption. Actor/session labels are metadata; durable Obveri generation and ownership evidence remain authoritative only inside their documented boundary.

## Roles

- **Decision owner:** approves product or risk decisions.
- **Outgoing owner:** current write owner of one worktree/workstream.
- **Successor:** proposed next write owner.
- **Reviewer:** reads a frozen candidate and must not share the writer lane.
- **Operator:** may invoke explicitly authorized broker actions.

One worktree has one write owner at a time. Conversation history is context, not ownership proof.

## Required handoff packet

The outgoing owner records:

1. build-manifest revision and specification revisions;
2. repository, baseline commit, absolute worktree and branch;
3. exact candidate digest and the recipe used to freeze it;
4. current task/requirement IDs and acceptance gates;
5. Obveri lease IDs, generation values, states and declared ports;
6. captured preflight/status/closeout evidence and exit codes;
7. external test/review evidence with its own assurance boundary;
8. unresolved blockers and request IDs;
9. next permitted action and explicitly forbidden effects.

Never place raw ownership tokens, pipe credentials, API keys or production secrets in the handoff packet.

## Normal handoff

1. Outgoing owner stops editing and freezes its exact candidate.
2. Run required tests/review for that frozen candidate.
3. Reconcile broker request IDs; no mutation remains indeterminate.
4. Close broker-owned local processes only when explicitly authorized, or document why they remain active.
5. Record current lease state and generation.
6. Publish the durable handoff packet.
7. Successor independently verifies repository/worktree/candidate identity.
8. Successor runs fresh preflight for its intended scope.
9. Only after admission succeeds may the orchestrating workflow transfer the write lane.

A prior `ALLOW` cannot be reused after candidate, worktree, ports or storage paths change.

## Stale-agent rule

A **stale agent** must not resume edits or lifecycle mutations from conversation memory. Fenced transitions require current generation, expected state and token evidence. A stale generation is rejected; it is not a prompt to guess credentials, kill a process or overwrite registry state.

If an old agent wakes after handoff, it may perform read-only diagnosis. Any state change requires current authority through the supported operator path.

## Indeterminate requests

After `REQUEST_INDETERMINATE`:

1. stop automatic retries;
2. preserve the original request ID and canonical payload digest;
3. query/reconcile durable broker evidence;
4. determine whether the operation committed, remains pending or failed;
5. escalate if evidence cannot establish one state.

Reusing the request ID with a changed payload is forbidden. Generating a new request ID to bypass uncertainty is also forbidden.

## Blocked or emergency handoff

If the outgoing owner disappears or local evidence is inconsistent:

- do not adopt unknown PIDs or listeners;
- do not delete registry/state/receipt files;
- preserve `MISMATCH`, `UNREACHABLE`, `CLEANUP_BLOCKED` and indeterminate states;
- create a decision record with owner, evidence and proposed recovery;
- require explicit human approval for any destructive recovery.

## Closeout

A handoff is complete only when the successor has a verified packet and fresh admission, or the workstream is durably marked blocked. “Message sent”, “agent stopped” and “PID exited” are not sufficient closeout evidence.
