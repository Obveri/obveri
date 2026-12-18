# Plan Readiness Question Protocol

## Purpose

This protocol prevents a planning or coding agent from converting an ambiguous request into the wrong product. It sits before Greenfield Phase 0 and requires an interactive clarification loop that aligns the intended outcome, Tech Stack and experience target with the decision owner's mental model.

The Obveri agent workflow applies this protocol. The core `obveri` CLI does not conduct conversations and does not parse this contract today.

## Fail-closed rule

If a material decision is unknown, contradictory or represented only by an agent assumption, record it in the **question register**, ask the user, and keep readiness at `blocked-awaiting-answers`.

**Do not begin implementation** until:

- every blocking question is resolved;
- the Tech Stack is approved or the decision owner explicitly delegates the choice;
- every applicable experience/visual target has approved evidence;
- acceptance checks describe an observable outcome;
- the human decision owner gives explicit **human approval** to proceed.

Research, option analysis and disposable mockup work requested by the user are allowed while blocked. Production code, irreversible architecture and full implementation are not.

Approval and owner labels in this record are operator attestations, not authenticated identities. Before opening the implementation gate, verify that every `approved_by` label matches the named human `decision_owner` and preserve the external approval evidence. Schema validity alone does not prove human authority.

## Interactive clarification loop

1. Inspect the request and all retrievable project evidence before asking anything. Do not ask the user for facts that the repository, linked documents or current system can answer.
2. Separate known facts, assumptions and unresolved decisions.
3. Add each unresolved material decision to the question register with category, why it matters, options, trade-offs and a recommendation.
4. Ask the user only the highest-impact questions for the current round. Prefer three to five concise questions over a long questionnaire.
5. When a choice is technical or unfamiliar, provide two to four viable options, explain the business/experience trade-offs, and mark one recommendation. Never silently choose a consequential option.
6. Record the answer, owner and resulting decision. Follow up when an answer creates a new contradiction or leaves an acceptance criterion untestable.
7. Repeat until no blocking question remains, then present one consolidated readiness summary for human approval.

Do not persist raw passwords, tokens, credentials, private customer data or sensitive personal information in the question register. Store a redacted summary or a reference to an authorized evidence location instead.

If the user says “choose for me,” that is explicit delegation—not approval of an invisible assumption. Record the delegated decision, the recommendation selected and its rationale, then include it in the final readiness summary.

## Mandatory question domains

### Product outcome

Clarify the target user, job to be done, business outcome, primary journey, non-goals, target platform and observable definition of success.

### Tech Stack

Confirm runtime/platform constraints, existing integrations, required portability, performance targets, team/maintenance constraints and prohibited technologies. If the Tech Stack is missing, propose options before asking for a decision. Each option must identify:

- suitability for the desired outcome;
- delivery speed and operational cost;
- visual/performance ceiling;
- portability and lock-in;
- important risks;
- the agent's recommendation and why.

Do not infer a low-fidelity stack merely because it is fast to prototype when the desired product has a high visual or performance bar.

### Experience and visual contract

For any UI, game, brand, media or customer-facing experience, require an explicit visual contract. Ask for at least one **reference image**, existing product reference, style board or equivalent description of the intended quality bar.

If no usable reference or Mockup exists, propose creating the **cheapest useful artifact** that can answer the risky visual questions before implementation:

- moodboard or reference board;
- wireframe for information architecture;
- high-fidelity Mockup for visual direction;
- one-frame art target for a game or animation;
- camera/lighting/material test or 3D greybox for spatial work;
- short motion prototype when timing and causal movement are part of acceptance.

Ask the user which artifact to create, offer a recommendation, create it only when requested, and obtain approval before treating it as an implementation contract. A textual description alone is insufficient when appearance or motion is a primary acceptance criterion.

For genuinely non-visual work, the decision owner may approve `not-applicable` with a rationale. The agent may not mark it not applicable silently.

### Acceptance and constraints

Resolve required states, accessibility, performance, security/privacy, data boundaries, error/recovery behavior, compatibility, timeline/budget constraints and forbidden effects. Acceptance checks must be observable by a human or executable by a test; “looks good” and “modern” are not complete criteria.

## Question register

Each question records:

- stable ID and category;
- the exact question;
- why the answer changes the plan;
- viable options and trade-offs;
- recommendation;
- answer and decision owner;
- `blocking` flag;
- status: `open`, `answered` or `resolved`;
- affected requirement, workstream or acceptance check.

An answered question remains unresolved when the answer is contradictory, unactionable or not reflected in the plan.

## Readiness decision

`blocked-awaiting-answers` means at least one blocking question, Tech Stack decision, experience contract or measurable acceptance check is missing.

`ready-for-human-review` means the register is resolved, the product outcome is complete, and the Tech Stack and experience contract are approved, but final implementation approval is still pending.

`approved` requires explicit human approval, an approved Tech Stack and an approved or explicitly not-applicable experience contract. Only this status may enter Phase 0 and implementation planning.

Use [`../schemas/plan-readiness.v1.schema.json`](../schemas/plan-readiness.v1.schema.json) and [`../examples/plan_readiness.example.json`](../examples/plan_readiness.example.json) as the durable record shape. These are operator contracts, not current CLI inputs.
