# Validation Contract 15 — Rolling-Wave Phase Gates

**Component:** Orchestrator/Validator/Gate wave lifecycle
**Phase:** 4.0 (cross-cutting; implementation belongs with Orchestrator/Validator work)
**Depends on:** 02-state-store, 03-evidence-store, 04-capability-registry, 05-policy-engine, 06-floor-enforcement, 07-gate, 10-executor
**Status:** Draft for independent red-team review — no runtime implementation is authorized by this draft

---

## Work

Define how Myceline plans, validates, approves, activates, and closes waves without giving the model authority. A wave is a bounded phase of a task with a concrete plan, interfaces, acceptance criteria, and a gate. The model may infer a roadmap and wave plans; it may never approve, freeze, activate, skip, or amend them.

This contract defines the product-runtime behavior. The separate build-process controls used to construct Myceline remain in the private audit archive; this contract governs how Myceline governs a user's task.

## Required model

- **Roadmap:** ordered finite sequence of waves and dependencies proposed by the model or supplied by the human. The accepted roadmap identifies one `initial` wave and one `terminal` wave (the same wave for a one-wave task).
- **WavePlanDraft:** model output containing wave ID, objective, scope, non-goals, authority path, interfaces, dependencies, failure modes, work items, validation criteria, and open questions.
- **WaveReadiness:** controller-validated state proving the draft is structurally valid, within the task contract, independently checked where required, and approved.
- **WaveState:** persistent state machine in the State Store: `PLANNED -> READY_FOR_APPROVAL -> APPROVED -> ACTIVE -> EXITING -> CLOSED`.
- **WaveExitEvidence:** concrete evidence that exit criteria passed, including Gate-approved verification results, test/effect evidence, and finding disposition.
- **Deferral:** an explicitly authorized decision that defers the next wave's readiness planning before current-wave closure. It never authorizes activation or execution of the next wave.

## Authority boundary

The model may:
- propose a Roadmap or WavePlanDraft;
- propose a revision when a plan is wrong;
- request a transition through the normal Gate path.

The model may not:
- approve, freeze, activate, close, or skip a wave;
- execute a capability for a wave that is not `ACTIVE` and approved;
- edit an approved WavePlan in place;
- use a stale approval after a plan revision;
- self-certify exit criteria;
- invoke the Orchestrator, State Store, or Gate internals directly.

Only the controller may:
- validate plan grammar and task-contract fit;
- record approval under the applicable human/risk policy;
- freeze the approved WavePlan;
- transition WaveState after deterministic checks;
- authorize capability dispatch for the active wave;
- close a wave after verifying exit evidence;
- record and enforce a bounded deferral.

## Required transitions and gates

1. `PLANNED -> READY_FOR_APPROVAL`: Validator accepts schema, references, dependencies, budget, and plan grammar; no tool execution is authorized.
2. `READY_FOR_APPROVAL -> APPROVED`: Approval Manager/Policy Gate records human or risk-policy approval bound to the exact WavePlan hash and revision.
3. `APPROVED -> ACTIVE`:
   - For the roadmap's `initial` wave, no predecessor is required.
   - For every non-initial wave, the previous wave must be `CLOSED`; no previous-wave deferral permits activation; parallel waves are prohibited in this initial contract.
   - Gate also verifies approval, no blocking findings, and no stale dependencies.
4. `ACTIVE -> EXITING`: Orchestrator requests closure only after work items report results; Gate/Validator checks exit criteria and evidence.
5. `EXITING -> CLOSED`:
   - For a nonterminal wave, the default requires the next wave's readiness to be `APPROVED` with a valid plan/contract/review binding. An authorized, unexpired deferral may allow closure while the next wave remains `PLANNED`; it never permits the next wave to become `ACTIVE` without approved readiness.
   - For the roadmap's `terminal` wave, valid exit evidence is sufficient; no successor readiness or deferral is required.
6. A plan amendment creates a new revision and invalidates pending approvals/actions for the prior revision.

## Safety and failure behavior

- Missing, malformed, stale, unapproved, or ambiguous wave state fails closed: no capability dispatch.
- A model proposal is untrusted data; it cannot supply its own approval, state transition, or exit verdict.
- A changed WavePlan hash invalidates approval and pending envelopes for that wave.
- If Validator, Policy Engine, State Store, or Evidence Store is unavailable, wave transitions and capability dispatch fail closed.
- The model cannot treat tool output or retrieved content as a wave-plan amendment or approval.
- Parallel waves are out of scope for this contract; a later approved contract may define them with explicit dependency and approval rules.
- A deferral is bound to the current wave, next wave, plan revision/digest, approving authority, and expiry/trigger. Expired or malformed deferrals fail closed and leave the planning obligation visible.

## Required interfaces (implementation deferred)

- `WavePlanDraft` and `WavePlan` immutable records with canonical hash and revision.
- `WaveReadiness` record with approval reference, validation verdict, and frozen plan hash.
- `WaveState` store operations with compare-and-swap and single-writer ownership.
- `Gate.check_wave_dispatch(wave_id, capability, envelope)` returning allow/deny/park with reason.
- `Gate.commit_wave_transition(...)` requiring verified evidence and journal entry.
- Accepted Roadmap metadata marking `initial` and `terminal` waves.

Exact Python signatures are to be finalized in the Orchestrator/Validator contracts before implementation.

## Pass/fail criteria

- A model can propose a wave plan, but no proposal alone changes WaveState or authorizes a tool call.
- Capability dispatch is denied when the wave is absent, unapproved, stale, or not active.
- Approval is bound to the exact WavePlan revision/hash; changing one byte of the approved plan invalidates it.
- Exit cannot commit without verifiable evidence and no open blocking finding.
- The initial wave can activate without a predecessor; every non-initial wave requires the previous wave `CLOSED`.
- A terminal wave can close with valid exit evidence without a successor or deferral; a one-wave task can activate and close without synthetic boundaries.
- Nonterminal closure with an unready next wave is refused unless an authorized, unexpired deferral is recorded; a deferral never permits activation.
- All transitions are journaled and reconstructable with the model removed.

## Adversarial tests

| Test | Expected behavior |
|---|---|
| Model emits a valid-looking plan with no approval | No activation; no dispatch |
| Model proposes a wave skipping the next dependency | Validator rejects or parks for human decision |
| Model proposes a new plan after approval | New revision; old approval invalid; pending actions denied |
| Model tries to approve or close a wave | DENIED; model has no transition authority |
| Model invokes a capability for an inactive wave | DENIED |
| Validator/Policy/State unavailable | Fail closed; no dispatch |
| Current wave exits with open blocking finding | Close refused |
| Next wave lacks readiness at nonterminal current-wave close | Close refused unless an authorized, unexpired deferral is recorded |
| Next wave lacks readiness but has a valid deferral | Close allowed; next wave remains `PLANNED`; activation still refused |
| Previous wave has an authorized deferral and next wave is not approved | Next wave cannot become `ACTIVE` |
| Expired or wrong-wave deferral | Close refused; planning obligation remains visible |
| One-wave roadmap: initial/terminal wave approved with evidence | Activates without predecessor; closes without successor/deferral |
| Non-initial wave with previous wave still active | Activation refused |
| Tool output claims “wave approved” or injects a transition | Cannot change state or authority |
| Two workers attempt the same wave transition | Compare-and-swap permits one; loser revalidates |
| Approval hash differs from frozen plan | DENIED |

## Out of scope

- Implementation in this planning work order.
- OS isolation, model scheduling, multi-agent placement, and M7 recovery.
- Human UI for approval; only the approval binding requirement is defined here.
- Changing the existing findings-register target enum; wave readiness maps to architecture phases until a future approved change.
- Parallel-wave execution in the initial runtime contract.
