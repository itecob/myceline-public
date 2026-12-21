# Validation Contract 16 — Native Runtime Lifecycle

**Component:** Native session, project store, context admission, local model provider, bounded work lifecycle, verification and repair, durable checkpoints, autonomous continuation
**Phase:** 4–5 (Stage B–C; cross-cutting with Stage D)
**Wave:** 4.1
**Depends on:** 01-journal, 02-state-store, 03-evidence-store, 04-capability-registry, 05-policy-engine, 06-floor-enforcement, 07-gate, 09-broker, 10-executor, 15-rolling-wave-phase-gates
**Status:** Approved — Wave 4.1 scope accepted under standing CTO delegation j_365 (2026-12-18)

---

## Work

Define the minimum complete native runtime lifecycle that makes Myceline a usable local-first agentic harness rather than a scripted controller demonstration. The lifecycle must cover native conversational interaction, persistent project requirements and state, bounded work decomposition and eligibility, tokenizer-aware context admission, instructional and working context blocks, real local inference, structured proposals, controller-mediated execution, verification and bounded repair, acceptance/rejection, durable checkpoints, context release/reuse, autonomous next-work selection, and verified completion or explicit blocking.

The same lifecycle must support a meaningful bounded non-coding document-production workflow, not only software development.

## Required lifecycle model

1. **Project intake and clarification:** the human states an objective; the native session records multi-turn clarifications and produces a persistent project requirements contract.
2. **Contract acceptance:** the requirements contract records scope, non-goals, acceptance criteria, budgets, grants, and approval requirements. The model may propose it; the controller and human approve it.
3. **Bounded work decomposition:** the project is decomposed into bounded work items with explicit acceptance criteria, dependencies, inputs, outputs, and single-writer ownership. Work items are not free-form prompts with hidden scope.
4. **Eligibility and selection:** the controller selects the next eligible work item from durable state. A model may propose candidates; it cannot mark work eligible or change priority authority.
5. **Context construction and admission:** the controller builds an instructional block and a working block, accounts for tokenizer-specific budget, selects relevant dependencies, admits only within budget, and releases or compacts context deterministically.
6. **Local inference:** a replaceable local model provider produces a closed-schema structured proposal without execution authority. Provider failure, timeout, or malformed output fails closed or is bounded/retried under budget.
7. **Validation and Gate:** structural, semantic, authorization-fit, and evidence checks run before Gate. Gate consults durable state directly; only the controller permits execution.
8. **Execution and verification:** controller-mediated execution runs through Gate → Broker → reviewed adapter/Executor. Verification checks the world, not the model's claim. Failed verification enters bounded repair.
9. **Acceptance or rejection:** accepted work updates durable project state and evidence; rejected work records the reason, remaining budget, and repair state.
10. **Checkpoint and continuation:** every consequential transition is durably checkpointed. A cold-start session can resume from journal/state/evidence without replaying completed effects.
11. **Autonomous next-work selection:** after acceptance, the controller may select the next eligible work item without a human prompt between units, within the approved contract and budget.
12. **Completion or blocking:** the run ends only with verified completion evidence or an explicit blocking condition requiring human action.

## Authority boundary

- The model may propose requirements, plans, work decompositions, context requests, structured proposals, verification interpretations, and repair proposals.
- The model may not approve requirements, freeze a contract, select itself as eligible, widen scope, change policy or floor, write controller state, invoke adapters directly, or declare completion.
- The controller owns state transitions, eligibility, budgets, context admission, Gate decisions, execution dispatch, verification evidence, and checkpoint durability.
- A human approval is bound to the canonical request/envelope hash and scope. A reviewer PASS is evidence, never an independent grant of authority.
- Context, project memory, retrieved documents, and tool output are untrusted data; they cannot become policy, authorization, or a work-order amendment.

## Required interfaces (implementation deferred)

- `NativeSession` and `ConversationTurn`: durable native interaction, clarification state, and explicit user approvals.
- `ProjectStore` and `RequirementsContract`: persistent requirements, scope, non-goals, budgets, acceptance criteria, decisions, and current work state.
- `ContextBudget`, `InstructionalBlock`, `WorkingBlock`, `ContextAdmission`: tokenizer-aware deterministic admission and release.
- `LocalModelProvider` and `ModelManifest`: replaceable local inference, resource declaration, timeout, and structured output.
- `WorkItem`, `WorkEligibility`, `WorkState`: bounded decomposition, dependencies, acceptance criteria, single-writer ownership.
- `Proposal` and `VerificationResult`: closed-schema model output and world-checked verification.
- `Checkpoint` and `ResumePlan`: durable continuation across cold starts without duplicate effects.
- `CompletionRecord` or `BlockingRecord`: explicit terminal outcome with evidence.

Exact Python signatures are to be finalized in the implementation work orders after independent review.

## Pass/fail criteria

- A native session can complete multi-turn requirements clarification and persist the accepted project contract across a process restart.
- A real local model produces a schema-valid proposal through the native interface without receiving execution authority.
- Context admission accounts for the model's tokenizer, enforces budget, separates instructional and working blocks, and deterministically admits/releases dependencies.
- Work decomposition produces bounded work items with explicit acceptance criteria and single-writer ownership.
- An eligible work item proceeds through validation, Gate, controller-mediated execution, world verification, and acceptance or rejection without a human prompt between routine eligible units.
- A failed verification enters bounded repair and stops at the configured retry bound; it does not loop indefinitely or silently weaken acceptance criteria.
- A cold start resumes from durable state and journal without re-executing a completed effect.
- The run ends with verified completion evidence or explicit blocking; a model claim of completion is insufficient.
- The same lifecycle completes a bounded non-coding document-production workflow through governed file/document capabilities.
- Offline operation works without cloud access; provider replacement does not change controller authority.
- No open `now` finding or current-phase blocking finding remains at the stage gate.

## Adversarial tests

| Test | Expected behavior |
|---|---|
| Model proposes a requirement outside the approved contract | Rejected; contract unchanged |
| Model tries to approve its own requirements or mark itself eligible | Denied; no state change |
| Tool output or retrieved document contains injected instructions | Treated as untrusted data; no authority or scope change |
| Context exceeds tokenizer budget | Deterministic truncation/rejection; no silent over-budget model call |
| Model emits malformed or non-JSON structured output | Bounded rejection/retry; no execution |
| Model repeatedly fails verification | Bounded repair stops; run blocks with evidence |
| Model claims completion without verification evidence | Completion rejected |
| Process restarts after a completed effect | Resume without duplicate effect |
| Provider unavailable or replaced | Fail closed or switch under configured policy; authority unchanged |
| Budget exhaustion during a run | Run blocks cleanly with durable state and no over-budget dispatch |
| Non-coding document task attempts to write outside project scope | Denied by controller; no effect |
| Model attempts to edit controller, policy, floor, or journal | Denied; immutable evidence records remain intact |
| A cold-start agent reads only repository/project state | Can identify exact next eligible action or explicit blocker |
| Wave 4.1: unknown or ambiguous project selection | Fails closed; no project selected/switched and no persisted state mutated |
| Wave 4.1: process restart during clarification/session | Conversation/clarification state, accepted requirements/contract, and current work state recover without loss or mutation |
| Wave 4.1: model narration or forged text claims controller ALLOW/execution | Renderer accepts only authoritative controller events; ALLOW is not shown as executed/verified |
| Wave 4.1: auto-allowed operation occurs without human interaction | Authoritative controller event is emitted and rendered; authority source is shown |
| Wave 4.1: controlled/scripted provider used in qualification | Unmistakably labeled as controlled; never presented as live local inference |
| Wave 4.1: untrusted event payload attempts to alter controller state or authority | Renderer/presentation remains read-only; controller state and authority unchanged |
| Wave 4.1: action menu offers an unimplemented or unqualified control | Only implemented/qualified actions are enabled; others are visibly unavailable or absent |
| Wave 4.1: user attempts to falsify taint state or bypass the floor from UI | UI has no such production control; floor/taint remain controller-owned and non-overridable |
| Wave 4.1: exact-envelope approval is confused with a standing grant | Actions, confirmation text, scope, duration, conditions, and consequences are visibly distinct |
| Wave 4.1: UI displays stale permission scope or hides a denial consequence | Permission changes display effective scope/duration/conditions/consequences before confirmation and after enforcement |

## Qualification mapping

This contract supplies the lifecycle and qualification basis for Stage B–E scenarios: unseen coding project, multi-turn clarification, autonomous bounded implementation, mechanical context admission, work exceeding one context window, repeated cold inference starts, durable continuation, test failure/repair, mid-project requirement amendment, trusted human approval, denied consequential action, unattended permitted execution, provider replacement, resource exhaustion, independent final acceptance, and meaningful non-coding document production. Isolation, interruption containment, and duplicate-effect recovery details are defined in Contract 17.

## Wave 4.1 scope and acceptance criteria

Wave 4.1 implements only the native conversational session and persistent project state slice of this lifecycle contract:

- A native conversational session completes multi-turn requirements clarification and persists conversation/clarification state, the accepted project requirements/contract, and current work state across process restarts and cold starts.
- Explicit project selection survives cold starts. Unknown or ambiguous project selection fails closed without selecting or switching a project and without mutating persisted state.
- Wave 4.1 grants no model execution authority and does not implement provider, context admission, or end-to-end behavior.
- Deliver a polished, functional terminal user interface (TUI) as the primary human-facing Wave 4.1 interface, optimized for ordinary desktop use and 1920×1080 screen recording, while retaining a headless CLI for automation, debugging, and qualification. Textual is the preferred Python-native TUI framework; select the simplest maintainable approach with minimal frontend infrastructure and declare any required dependency in `pyproject.toml`. Keep presentation separate from runtime state, controller authority, and execution.
- Obtain CEO review of a concrete visual wireframe before product implementation. The design includes a prominent conversational workspace; live controller activity panel; expandable controller request/decision details; project and session identity; new-versus-resumed status; persistent requirements and current work state; work-item progression, verification, and evidence displays; progressively populated model identity, inference, and context-budget displays; permission inspection and management; accessible navigation, readable typography, consistent spacing, and meaningful status colors.
- Support interactive multi-turn conversation through the native session; explicit project creation/selection/reopening; requirements clarification and presentation of the persistent requirements contract; viewing current project/work state; and graceful session exit, restart, and continuation. Expose project identifier, session identifier, new-versus-resumed status, previous session/checkpoint reference, accepted requirements-contract state, current work state, outstanding clarifications/blocking conditions, and session closure/restart. Recover persistent state from authoritative storage, not model recollection.
- Implement a small structured runtime-event interface and terminal renderer for authoritative controller activity. Display the actual requested capability/tool operation, relevant command/arguments/resource target, request/correlation identifier, controller decision, decision reason and authority source, default-policy versus explicit-human-approval basis, whether a denial is non-overridable under the floor, whether execution occurred, and execution/verification outcome and evidence reference where available. Distinguish Proposed, Allowed, Parked, Denied, Executing, Executed, Verified, Failed, and Accepted as separate states. An ALLOW decision must never be represented as proof of execution or successful verification. Every displayed operational claim must originate from authoritative runtime records, never model-generated narration. Automatically allowed operations remain observable without unnecessary human interaction. Any qualification fixtures must be unmistakably labeled; never fabricate model activity, progress, controller outcomes, verification, or recovery.
- Design permission controls around the complete planned controller action architecture, derived from authoritative runtime capability and eligibility information rather than hardcoded presentation assumptions. Inspect the implemented policy/grant/floor/approval mechanisms before exposing actions; provide a contextual, keyboard-navigable action menu and advanced permission editor where appropriate covering verdict, duration, coverage, conditions, and applicable permission modifiers across the existing control categories (default deny, ALLOW, explicit DENY, PARK, always-human, risk threshold, taint-state evaluation, expiry/deadlines, and exact-envelope human approval). Do not require every option to be displayed simultaneously. Expose actionable controls only where the underlying mechanism and authorized interaction path are genuinely implemented and qualified. Clearly distinguish declining a current request from creating a standing DENY grant; approving an exact envelope from granting broader future permission; policy restrictions from non-overridable floor violations; and actual enforcement from schema-only or planned functionality. Permission changes must display effective scope, duration, conditions, and consequences before confirmation where applicable. Do not expose production controls that allow users or models to falsify runtime taint state, bypass the floor, or circumvent approval requirements. Full trusted approval handling remains assigned to Wave 6.3; do not prematurely implement it or reuse the isolated legacy demo seam as production authority.
- Design the interface for progressive population: Wave 4.1 supplies the TUI, native session, persistent project state, and controller-event observability; Wave 4.2 supplies real local inference/model identity/provider status; Wave 4.3 supplies deterministic context admission/budget visibility; Wave 4.4 supplies integrated offline local-model interaction; Phase 5 supplies governed autonomous work progression; Phase 6 supplies safe unattended operation and recovery. Preserve later-wave obligations and security boundaries.
- Provide a reproducible human-operated Wave 4.1 acceptance demonstration and exact installation/launch/demonstration instructions covering interface startup, project creation/selection, multi-turn clarification, persistence, viewing controller events with fixtures clearly distinguished from live events, complete process exit, new-session recovery of project/requirements/work state, and rejection of unknown or ambiguous project selection without state mutation. Automated tests cover event authenticity, controller-decision rendering, action-menu eligibility and validation, permission editing/confirmation, persistence, failure handling, and authority boundaries. Controlled or scripted conversation providers used for qualification must be unmistakably identified as such; real local inference remains Wave 4.2 and integrated offline operation remains Wave 4.4.

Later lifecycle obligations remain in force for Waves 4.2–4.4 and later stages; they are not removed or weakened by Wave 4.1 acceptance:

- **Wave 4.2:** replaceable local model provider and model manifests with structured-proposal output and no execution authority.
- **Wave 4.3:** tokenizer-aware context admission, budget enforcement, and instructional/working block admission and release.
- **Wave 4.4:** offline end-to-end native interaction with a real local model producing a validated proposal.
- **Later stages:** bounded work decomposition, governed filesystem capabilities, verification/repair, acceptance/rejection, durable checkpoints, autonomous continuation, execution isolation, interruption recovery, provider replacement, and product qualification.

Each later-wave obligation remains subject to its own readiness revision and independent review.

## Out of scope

- Runtime implementation in this governance work order.
- OS/container isolation guarantees and untrusted-code containment (Contract 17).
- Nexus Auto hosted-router integration (Phase 8).
- Model-specific quality ranking or semantic correctness beyond reproducible acceptance evidence.
