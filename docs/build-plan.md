# Myceline Build Plan

**Version:** 0.2.0
**Status:** Public-safe architecture roadmap; see README for currently implemented versus planned capabilities
**Date:** 2026-12-18

---

## 1. What Myceline is

Myceline is a local-first, general-purpose, controller-governed agentic runtime with a native conversational interface and persistent project state. It runs selected models on appropriately provisioned local hardware and executes multi-step workflows where the model infers solutions but never holds authority. A deterministic controller (policy engine + gate + broker) owns all execution authority. Every action is journaled, every effect is verified, and every permission is explicit. The default runtime must operate offline and remain useful for both software development and bounded non-coding document workflows.

The design principle, stated once:

> The model infers. The controller permits. Real code executes. The journal remembers.

### 1.1 What Myceline is not

- Not a chat-only wrapper without persistent project state, bounded work decomposition, or controller-mediated execution.
- Not a cloud service; local-first operation and offline use are required.
- Not a single-model tool-calling loop; model providers are replaceable and may include local runtimes and the Nexus Auto route.
- Not an unconstrained autonomous agent; the controller owns authority, eligibility, and execution.

### 1.2 What Myceline produces

A framework where a human defines a task, one or more models reason about it, and the framework executes the resulting actions under enforced policy. The human retains full authority over what is permitted. The framework retains full authority over whether permissions are enforced.

---

### 1.3 Minimum complete runtime lifecycle and qualification

Myceline must be usable as a native conversational work environment, not merely a scripted controller demonstration. The minimum complete runtime lifecycle is:

1. Native conversational intake with multi-turn requirements clarification.
2. Persistent project requirements, task contract, decisions, and work state.
3. Bounded work decomposition with eligibility and single-writer ownership.
4. Tokenizer-aware context construction and deterministic admission of instructional and working blocks.
5. Real local model inference producing structured proposals without execution authority.
6. Controller-mediated execution through Gate, Broker, and reviewed adapters.
7. Verification against the world and bounded repair/retry on failure.
8. Acceptance or rejection with linked evidence and durable checkpoints.
9. Context release/reuse and autonomous next-work selection.
10. Verified completion or explicit blocking, resumable after a cold start.

The integrated delivery sequence is Stage A–E in Section 7. Product qualification must cover the 20 scenarios in Section 7.4: an unseen coding project, multi-turn clarification, autonomous bounded implementation, mechanical context admission, work exceeding one context window, repeated cold inference starts, durable continuation, test failure/repair, mid-project requirement amendment, trusted human approval, denied consequential action, unattended permitted execution, unauthorized network attempt, controller modification attempt, inference interruption, recovery without duplicate effects, provider replacement, resource exhaustion, independent final acceptance, and a meaningful non-coding document-production workflow. Each requires reproducible mechanical, evidentiary, or independent-review evidence.

---

## 2. Component list

Each component has a single responsibility. No component does two things. The interfaces between them are explicit and typed.

### 2.1 Coordination Plane (decides, cannot act)

#### Orchestrator

Owns the state machine. Determines what decision is needed next, selects the appropriate model invocation, and drives the workflow forward. It does not execute anything. It does not have opinions about what the model should produce.

At intake:
- Receives the user's objective
- Establishes a task contract (scope, grants, budgets, acceptance criteria, expiry) with the user
- Requests a plan from the model
- Validates the plan against the task contract and a plan grammar
- Freezes the accepted plan into an explicit state machine

During execution:
- Determines the next eligible transition from the state machine
- Requests the appropriate model invocation (plan, reason, generate, classify, evaluate)
- Receives the model's structured output
- Passes it to the validator and policy engine
- On approval, passes the canonical envelope to the gate

#### Scheduler

Owns placement and timing. Two loops:

- **Routing (ms):** send a request to an already-resident model with capacity
- **Residency (seconds):** load/evict models, rebalance placement across GPUs and RAM

The scheduler can defer, queue, or refuse to place. It can never permit. A denied action is unschedulable — rescheduling is not a path around the gate.

Model manifests declare resource requirements statically at registration. The scheduler uses these to make placement decisions without consulting the model.

#### Validator

Checks proposals for:
- **Structural validity** — schema compliance, closed enum, no extra fields
- **Semantic validity** — referential integrity, ranges, types
- **Authorization fit** — does this action fall within the task contract?
- **Evidential support** — is the claimed precondition supported by something in the evidence store?

Produces verdicts. Advisory. The gate consumes them.

#### Evaluator

Assesses quality of outputs (is this code correct, is this copy persuasive, is this architecture sound). Often a model call. Produces data — a score, a finding, a classification. The evaluator has no authority. Its output is consumed by a deterministic rule.

#### Policy Engine

Computes ALLOW / DENY / PARK given:
- The task contract
- Active grants for this principal
- Current state (including taint level)
- The canonical execution envelope

Pure function. Same inputs, same answer. No model call. No judgment about whether the action is *good* — only whether it is *permitted*.

#### Budget Manager

Tracks and enforces: steps, tokens, wall-clock, monetary cost, tool attempts, retries, data access, externally visible effects. Reserves before dispatch, reconciles after. Enforced regardless of outcome — a rejected proposal still costs a step.

#### Approval Manager

Routes PARK'd envelopes to a human. Presents structured data (capability, resolved resource, diff, consequence, risk class, budget remaining). Never model-authored text. Binds approval to a hash of the canonical execution envelope. Caps prompts per run to prevent consent fatigue.

### 2.2 Gate

The enforcement point. The only component that can block execution. Sits on the boundary between the coordination plane and the execution plane.

The gate:
1. Receives a canonical execution envelope (resolved resource, args, principal, destination, preconditions, policy version)
2. Consults the state machine directly — verifies `state == expected`
3. Consults the policy engine — gets a verdict
4. Consults the validator — gets a verdict
5. If any verdict is DENY → block, record, return observation to model
6. If any verdict is PARK → park the envelope, release the model, route to human
7. If all verdicts are ALLOW → write PREPARED to journal, dispatch to executor via broker

The gate re-validates at dispatch time (TOCTOU protection). If state has changed since approval, the approval is void.

### 2.3 Execution Plane (acts, cannot decide)

#### Broker

Holds all credentials. The model never sees a secret. Exchanges a gate-approved envelope for a short-lived, narrowly-scoped token. Can only attenuate, never amplify.

#### Executor

The hands. Fixed behavior, no discretion, no fallback that guesses. Receives the canonical envelope (not the proposal). Executes idempotently. Returns a structured result.

One adapter per capability. Adapters declare:
- Namespace (hierarchical, prefix-grantable)
- Input schema (JSON Schema, additionalProperties: false)
- Preconditions (assertions checked before execution)
- Postconditions (assertions checked against the world after execution)
- Dry-run (what would change — rendered for human approval)
- Risk class, reversibility, egress flag, resource pattern

#### Sandbox

Isolation for execution. Least-privilege credentials per capability. Timeout. Output size cap. Network egress only where the capability declares it.

### 2.4 Persistence Plane

#### Journal

Append-only, hash-chained, segment-rotated record. Entries are never modified or deleted. Corrections are new entries that supersede. Sealed segments are immutable at the filesystem level.

Lifecycle per effect:
```
PREPARED → AUTHORIZED → DISPATCHED → RESULT_RECORDED → VERIFIED → COMMITTED
```
Ambiguous outcomes enter RECONCILING, not "assumed failed."

#### State Store

Current workflow state per run. Versioned, compare-and-swap. Single writer per state object. Parallel branches own their own state.

#### Evidence Store

Sourced facts and observations. The validator checks claims against this. Append-only.

#### Artifact Store

Versioned work products (code, documents). Git-backed.

### 2.5 Finding disposition

Evaluator, validator, and reviewer findings are data, not orders. Every finding carries a resolution target from a closed set — `now`, `before_phase_N` (N = 2..8), `M7`, or `rejected_with_reason` — plus falsifiable acceptance criteria and a rationale. A deterministic disposition rule validates the target; the model may propose but cannot decide. Findings live in an append-only, journaled register. The orchestrator and gate consult the register before a phase transition: an open `now` finding blocks completion of the current state, an open `before_phase_N` finding blocks entry to phase N, and an open `M7` finding blocks M7 hardening/qualification (Stage E, build-plan Phase 7) completion. Phase 8 is Nexus Auto terminal integration, not M7 hardening. A finding is resolved only by a gate-approved transition citing verification evidence, never by the model that produced it. `rejected_with_reason` is closed with mandatory reasoning and never blocks. Full contract: `docs/validation-contracts/08-finding-disposition.md`.

### 2.6 Rolling-wave phase gating

The Orchestrator must not freeze the entire task into one unchangeable plan at intake. It maintains a coarse roadmap and plans one wave at a time. A wave is a bounded phase with a concrete plan, interfaces, acceptance criteria, and a gate.

1. The model proposes a roadmap and a `WavePlanDraft`; it has no authority to approve, freeze, activate, skip, or amend a wave.
2. The Validator checks the wave plan against plan grammar and the task contract.
3. The Policy/Approval Gate records human approval under the applicable risk policy and freezes the approved wave plan into State Store state.
4. The runtime Gate authorizes capability dispatch only for the active approved wave. Unapproved, stale, skipped, or inactive waves fail closed.
5. While the current wave runs, the next wave may be drafted and reviewed, but it cannot activate until the current wave's exit evidence passes and the next wave's readiness is approved. By default, the next wave must be readiness-approved before the current wave closes; a bounded, explicitly authorized deferral may delay only that readiness planning and never activation.
6. An approved wave plan cannot be edited in place; a change creates a new revision that must pass the same gate and invalidates pending actions bound to the old revision.
7. Parallel waves are prohibited in this initial contract; a later approved contract may add them with explicit dependency and approval rules.

The product contract for this behavior is `docs/validation-contracts/15-rolling-wave-phase-gates.md`. It is drafted for review and is not implemented by Phase 3.2. The build-controller enforcement that governs how agents build Myceline is specified separately in `docs/build-controller/PHASE-READINESS-001.md`.

---

### 2.7 Native runtime lifecycle components

- **Native session / CLI:** conversational interface, multi-turn clarification, durable session state, and explicit project selection.
- **Project store and requirements contract:** persistent requirements, scope, decisions, acceptance criteria, checkpoints, and current work state across cold starts.
- **Context admission:** tokenizer-aware budget accounting; separate instructional and working blocks; deterministic selection, admission, compaction, and release of dependencies.
- **Local model provider:** replaceable local inference backend (for example llama.cpp or a compatible local server) with model manifests and structured-proposal output; no execution authority.
- **Work decomposition and eligibility:** bounded work items, acceptance criteria, dependency ordering, single-writer state ownership, and autonomous next-work selection.
- **Verification and repair:** deterministic tests/checks, bounded repair attempts, acceptance/rejection, and linked evidence.
- **Execution isolation:** containment for untrusted generated code, controlled test execution, exact-envelope approvals, interruption recovery, and no duplicate effects.

---

## 3. Capability model

### 3.1 Namespaces

Hierarchical, prefix-grantable, dotted notation:

```
fs.read  fs.write  fs.delete
net.egress.http  net.listen
proc.spawn  proc.signal
secrets.read  secrets.write
email.send
payments.charge  payments.refund
crm.read  crm.write
git.commit  git.push
```

Grant at any prefix covers all descendants. Explicit DENY always beats ALLOW. No upward inheritance.

### 3.2 Severity tiers

| Tier | Behavior | Examples |
|---|---|---|
| Normal | No prompt, journal only | fs.read within contract scope |
| Sensitive | Prompt once per session, or auto-approve below threshold | fs.write within project, net.egress read-only |
| Critical | Always prompt + step-up auth, or four-eyes | secrets.read, email.send, payments.*, proc.spawn, fs.delete |

### 3.3 Boundary rule

Draw the capability boundary where risk is uniform. If arguments change the risk class, the boundary is wrong. Bash fails this test. Do not offer bash in MVP. Offer its constituents.

When bash is genuinely needed: break-glass action. Always critical. Always prompts. Never preset-coverable.

### 3.4 Grants

Structured as: verdict × duration × coverage × condition.

| Field | Values |
|---|---|
| Verdict | ALLOW, DENY, PARK |
| Duration | once, this_run, session, persistent (always with expiry) |
| Coverage | instance, action class, group, resource pattern |
| Condition | risk_at_most, budget_under, before_deadline, taint_clean |

Modifiers (default off): max_uses, max_usd, four_eyes, notify, step_up_auth, timebox, ask_again_after_n.

Consent cannot exceed the task contract or the non-overridable floor. The human can narrow the model's authority; never widen it.

### 3.5 Presets

At project creation, user picks a preset. Covers ~80% of capabilities with sensible defaults. Uncovered capabilities default to PARK.

Available presets (MVP): `code_assistant`, `research`, `personal_automation`, `sandbox`.

### 3.6 Observe mode and generated review

Uncovered capabilities run in observe mode: allowed, logged, no prompt. After N events or T time, the system generates a review proposal: grouped by (namespace, resource_pattern) with counts, blast radius, evidence. The user approves, narrows, denies, or keeps observing. Approved proposals become grant records.

Target: 5-10 human decisions per week, not per day.

---

## 4. Model architecture

### 4.1 Hardware

Use an appropriately provisioned local development machine for the selected model. Exact workstation specifications remain private; no particular GPU is required by the UI or controller tests.

### 4.2 Model tiers

| Tier | Model class | VRAM | Purpose |
|---|---|---|---|
| Fast | 1.5-4B, Q4/Q8 | 2-4GB | Classification, extraction, routing, simple tasks |
| Standard | 7-14B, Q4-Q8 | 5-10GB | Primary reasoning, code generation |
| Deep | 30B+ MoE, Q4 | 3-4GB VRAM + 15-20GB RAM | Escalation for complex reasoning. Expert offload to pinned RAM. ~10-20 tok/s |

### 4.3 Model manifests

Static registration. Each manifest declares:
```
model_id, quant, weights_vram, kv_bytes_per_token, max_context,
max_slots, min_vram, preferred_vram, fallback_tiers[], chat_template, tokenizer
```

The scheduler refuses placements that don't fit. KV cache is the hidden budget — context length × concurrent slots is what OOMs. Budget per slot, cap concurrent slots.

### 4.4 Inference server

llama.cpp (`llama-server`) per model process. Use its parallel slots and continuous batching. Do not build a custom batcher.

Bounded queues per model. When full, scheduler returns BUSY → orchestrator defers.

### 4.5 Control path isolation

Gate, journal writer, policy engine, and orchestrator run with reserved CPU cores and memory (cgroups). Inference processes cannot OOM or starve the control path. Journal writes are fsync'd. Journal disk is separate from anything inference can fill.

---

## 5. Concurrency model

### 5.1 Runs

Many runs concurrently. Each run has its own state machine, contract, budget, and journal namespace.

### 5.2 Parallel agents within a run

Fork/join. Each parallel branch owns its own branch state. The join is a single-writer event. No lease on the run — a lease on each state object.

### 5.3 Work items

Claim-based work queue with a lease:

- Agent claims a work item (registered → in_use)
- Lease has `expires_at` — return to pool on expiry, attempt_count++, dead-letter at max
- Completion is idempotent (idempotency key on completion, not just on work)
- Agent proposes completion → gate verifies → gate commits
- The claim unit is a work item (a function, a document section, a record batch) — defined per workflow, not hardcoded

### 5.4 Shared resources

Optimistic concurrency on resource version. Two runs touching the same resource: version check at dispatch, conflict → revalidate.

---

## 6. Power of Ten rules applied

Gerard Holzmann's rules for JPL safety-critical code, mapped to the agentic framework:

| # | Rule | Enforcement | Failure mode prevented |
|---|---|---|---|
| 1 | No complex flow constructs | State machine transitions are closed and declared | Model causing an untraceable workflow path |
| 2 | All loops have fixed upper bounds | Hard budgets: steps, tokens, wall-clock, retries, queue depth | Infinite loops, runaway cost |
| 3 | No dynamic memory allocation after init | Registry, contract, grant set frozen at intake | Runtime expansion of model capability |
| 4 | No function > ~60 lines | Work items are single-purpose, bounded artifacts. One decision per invocation. | Context exhaustion, scope creep, prompt dilution |
| 5 | ≥2 assertions per function | Every capability declares preconditions + postconditions, checked | Silent incorrectness |
| 6 | Smallest possible scope for data | Minimal context per invocation; token grants one resource | Context drift, privilege violations |
| 7 | Check every return value | Verify every result against the world, not the receipt | Hallucinated state |
| 8 | Limit preprocessor to simple substitution | Prompt templates are static, reviewed, non-composing | Prompt-generates-prompt |
| 9 | Max one level of pointer dereference | Model uses abstract refs; registry resolves ref→resource, once | Reference chains |
| 10 | Zero warnings tolerated | All checks run, any failure blocks commit | A warning that doesn't block is a check that doesn't exist |

Rule 10 extends to review findings: a non-blocking finding is a warning that must be dispositioned with a resolution target, acceptance criteria, and rationale — never ignored or left as vague future work.

These rules apply to both the generated code (work items) and the framework's own code.

---

## 7. Build order

**Delivery-order interpretation:** Architecture phases define component dependency order for the full runtime; the integrated Stage A–E sequence defines the realigned product delivery order; hackathon M0–M8 milestones define vertical-slice integration using interfaces or controlled substitutes. See `docs/build-controller/DELIVERY-ORDER.md` for the approved reconciliation.

**Integrated Stage A–E sequence:**

- **Stage A — Reconciliation and security correction.** Amend roadmap, wave registry, delivery order, and minimum contracts; formally record and fix the legacy Gate authority defect; preserve the accepted kernel. Exit: governance amendment reviewed and approved; Gate remediation independently verified; baseline preflight/CI pass.
- **Stage B — Native interaction and local inference.** Native conversational CLI/session, persistent project state, one real local provider, tokenizer-aware context admission, and instructional/working blocks. Exit: a real local model completes a validated proposal through the native interface with deterministic context admission and durable project state, offline.
- **Stage C — Autonomous work lifecycle.** Bounded work decomposition and eligibility, governed filesystem capabilities, verification, repair, acceptance/rejection, checkpoints, and autonomous next-work selection. Exit: repeated work units execute without human instructions between units; artifacts, evidence, state, and journal verify the run.
- **Stage D — Safe unattended coding.** Execution isolation, controlled test execution, trusted approval handling, offline operation, interruption recovery, and cold-start continuation. Exit: untrusted generated code is contained; exact-envelope approval works; a killed inference process resumes without duplicate effects.
- **Stage E — Product qualification and release.** Qualify an unseen coding project and a bounded document-production non-coding workflow; run the adversarial matrix; complete installation, reproducibility, evidence, independent final acceptance, and publication.

Dependencies flow downward. Each phase must pass its validation contract before the next begins. No production adapter implementation is authorized before the Gate authority defect is resolved and independently verified.

### Phase 1: Foundation

| Step | Component | Depends on |
|---|---|---|
| 1.1 | Journal (append-only, hash-chained, segment rotation) | Nothing |
| 1.2 | State store (versioned, compare-and-swap) | Journal |
| 1.3 | Evidence store (append-only) | Journal |

### Phase 2: Policy and gate

| Step | Component | Depends on |
|---|---|---|
| 2.1 | Capability registry (namespace, schema, adapter interface) | Nothing |
| 2.2 | Policy engine (contract + grants + state → verdict) | Registry |
| 2.3 | Floor enforcement (structural checks) | Policy engine |
| 2.4 | Gate (consults state machine + policy + validator, dispatches or blocks) | 1.1, 1.2, 2.1, 2.2 |

### Phase 3: Execution

| Step | Component | Depends on |
|---|---|---|
| 3.1 | Broker (credential hold, token minting, attenuation) | Gate |
| 3.2 | Executor framework (canonical envelope → idempotent execution) | Broker |
| 3.3 | Gate authority boundary remediation and runtime foundation (Stage A) | Executor |

#### Phase 3.2 — Executor framework (detailed)

**Goal:** provide the single execution plane beneath Broker. Gate authorizes, Broker admits the credential boundary, and the Executor runs the exact registered adapter for the exact Gate-authorized request. The Executor has no discretion: it cannot permit, choose credentials, select an alternate adapter, retry, or commit workflow state.

**Required authority path:**

```text
Gate accepted dispatch
  -> durable GateAuthority authorization + frozen envelope
  -> Broker.mint / Broker.with_credential
  -> exact registered Executor callback
  -> exact capability AdapterBinding
  -> adapter implementation
  -> ExecutionResult
  -> BrokerResult
  -> Gate mandatory brokered-result verification (accepted envelope hash/capability + evidence)
  -> Gate state commit
```

**Non-negotiable executor rules:**

1. The model never receives an Executor, Broker, adapter callback, `CredentialAccess`, or `AuthorizedRequest`; only Gate/Broker trusted code invokes the Executor callback.
2. `AdapterBinding` lookup is exact-match by capability against a frozen, human-reviewed registry loaded at startup. Missing, duplicate, mismatched, or disabled bindings fail closed; there is no fallback or inferred capability.
3. `effect_key` is the exact canonical `envelope_hash`. Adapters must be naturally idempotent (read-only) or idempotent for `effect_key`; the Executor does not retry.
4. `ExecutionRequest` is immutable and derived only from Broker's Gate-owned `AuthorizedRequest`. Caller-supplied request payloads, arguments, timeouts, credentials, or adapter selections are never accepted.
5. `CredentialAccess` is forwarded only to bindings that declare `requires_credential=True`; other adapters receive `None`. No adapter may retain, log, serialize, or return a secret or token.
6. `ExecutionResult` is a bounded, finite, secret-free JSON shape with `status` (`SUCCEEDED|FAILED|DENIED|UNRESOLVED`), closed-vocabulary `reason_code`, `verified: bool`, `effect_key`, `capability`, bounded `payload`, required `payload_taint` (`trusted|untrusted`), and `evidence_id`/`payload_evidence_id` (non-null after evidence insertion; both null only for (a) pre-invocation failures, (b) post-invocation `UNRESOLVED`/`evidence_unavailable`/`verified=false`, or (c) post-invocation `UNRESOLVED`/`secret_output_rejected`/`verified=false` when full-claim secret scan prevents persistence). Cases (b)/(c) write no final seal, commit no Gate state, preserve spent admission, and never retry; they must not be relabeled as each other. `verified=True` only when `status=SUCCEEDED` and postconditions pass. Size accounting applies to the complete final wire result including framing/evidence_id.
7. Gate must not infer effect success from `BrokerResult.status=SUCCEEDED` alone. The brokered path requires a concrete trusted verifier with the accepted frozen envelope hash/capability and EvidenceStore receipt; it must require `ExecutionResult.status=SUCCEEDED`, `verified=True`, exact `effect_key`/capability, and matching evidence. Any other result, missing verifier/evidence, exception, timeout, invalid shape, or failure maps to `RECONCILING` with no workflow commit.
8. Pre-effect deterministic failures may return `FAILED` or `DENIED` with `verified=False`; adapter exceptions, timeouts after invocation, output-limit kills, and malformed results after invocation are `UNRESOLVED` with `verified=False`, spent admission state preserved, and no automatic retry. Stage D/E hardening (M7) owns reconciliation.
9. Executor enforces configured per-adapter timeout and output limits. In-process Python timeout is cooperative and cannot preempt a blocked call; process/network adapters must use enforceable timeout/kill mechanisms. OS/process/network isolation remains Stage D/E hardening (M7) and is not claimed by Phase 3.2.
10. Executor records a trusted EvidenceStore execution claim after an adapter invocation. If evidence insertion fails after an effect may have occurred, the result is `UNRESOLVED` with `evidence_id=null` and `verified=False`, never success. The existing M1 `FilesystemExecutor` is a controlled demo substitute, not the Phase 3.2 Executor.
11. **Capability-aware canonicalization:** Gate, Policy, Floor, Broker, and adapters share one trusted canonicalizer/profile (`path_strict`, `url_strict`, `opaque_text`, `literal_path`, `host_strict`) and versioned envelope hash. Noncanonical resource/path/URL syntax is rejected, not repaired; opaque message/argv/content bytes are preserved; encoded URL delimiters never become new path/query structure. Contracts 05/06/07/09 must be amended before implementation.
12. **Trusted inventories:** startup constructs immutable operation-specific `ProtectedResourceInventory` (controller/audit/secret resources deny all; immutable `/assets` executable/interpreter/dependency/config assets deny read/write/commit/cleanup and are execute-only via exact approved `proc.spawn`; writable `/workspace` is disjoint from all protected/asset roots), `SecretResourceInventory`, and `SecretInventory`/`SecretOutputScanner`. Unsafe overlap fails startup. Adapters reject protected/secret resources even with permissive Gate/Floor. Filesystem race protection uses the explicit reviewed-code trust model: trusted writers are the controller/Gate/Broker/Executor/reviewed adapters and human-approved content-pinned proc.spawn executables; the model and non-approved/untrusted processes have no OS write/rename/delete authority over workspace root, ancestors, or descendant parents used for resolution/cwd/temp/replace/cleanup/Git metadata; startup records actual controller uid/gid/groups and verifies roots/inventories; same-identity controller + approved pinned code is supported, unapproved/mutable executables or untrusted writable parents are rejected/disabled; Phase 3.3 does not claim uid/gid isolation or hostile-process containment (M7).
13. **Scoped exact grants:** multi-resource adapters require the Contract 09 revision 4 `scoped_exact` provider selection; returned grants remain exact-scope with cumulative budgets/generations/revocation/audience identity, never wildcard or model-selected refs.
14. **Secret scanning:** SecretInventory covers all loaded secrets and raw tokens for the Broker epoch, including rotated/revoked/previous values; SecretOutputScanner scans every result before success evidence and Broker final scan. Unknown arbitrary secrets are not promised detectable; sensitive-resource restrictions and Stage D/E hardening (M7) isolation apply.
15. **Evidence lineage/finality:** Executor writes a payload-lineage record (taint=`payload_taint`) and a provisional trusted execution receipt referencing `payload_evidence_id`; Broker writes a positive `execution_final:<effect_key>` seal only after final wire validation, final secret scan, durable token finishing, and required USE audit. All three evidence claims carry digest-only `scope_sha256` (no raw resource/destination/authorization_id) and are fully SecretOutputScanner-scanned before persistence. Gate/consumers require the positive seal bound to provisional/payload/result hashes and EvidenceStore trusted `writer_principal`/namespace policy (`executor` for payload/provisional, `broker` for final seal, intake denied reserved namespaces); absence of a denial never establishes finality, and any failed step/seal write leaves no final receipt for every reader. Consumers derive content claims from payload lineage so untrusted file/process/HTTP content stays untrusted. Depth convention is zero-based over the complete final wire result (depth 16 inclusive); complete wire size includes both evidence ids.
16. **Git no-transport barrier:** git.commit rejects promisor/partial-clone/missing-object repositories before Git effects, installs a verified no-lazy-fetch/protocol-deny barrier before the first Git command, and uses literal plumbing; no implicit fetch/remote helper execution.
17. **Admission-lock release bound:** Broker holds the global admission/revocation lock only through admission linearization/ADMIT audit/pre-callback authority check, then releases it before callback. Post-callback final validation, secret scan, Broker finishing, USE audit, and seal persistence use per-token/durable state and must not block unrelated admissions/revocations beyond the network deadline+<=250 ms cleanup; slow persistence after socket close is tested with a separate admission/revocation thread and yields spent authority/no late request/no retry/no final seal or Gate commit on failure.

**Required interfaces (implemented under Contract 10):**

- `ExecutionRequest`: immutable fields derived from `AuthorizedRequest`: `proposal_id`, `run_id`, `principal`, `capability`, `resource`, `destination`, `arguments_json`, `envelope_hash`, `effect_key`, `authorization_id`, `policy_version`, `canonicalization_profile`, `schema_version`.
- `AdapterBinding`: exact `capability`, `adapter_id`, implementation callable/object, `requires_credential`, `egress`, `enabled`, `timeout_seconds`, `max_result_bytes` (`512..65536`), `idempotency_mode` (`natural|effect_key_required`), `payload_taint_default`, inventory/policy references, and metadata matching the frozen `CapabilityRegistry`.
- `ExecutorAdapterRegistry`: frozen exact-match binding map; rejects duplicates, missing registry metadata, and mismatches.
- `ExecutionResult`: public structured result described above, including `payload_taint` and legal `evidence_id` rules.
- `Executor`: exposes exact stable callback(s) for Broker's `AdapterRegistry`; receives `(AuthorizedRequest, CredentialAccess)`; invokes an adapter at most once; returns the final wire result.
- `verify_brokered_result(envelope: FrozenAuthorizedEnvelope, broker_result: BrokerResult) -> bool`: mandatory Gate verifier with accepted envelope hash/capability and EvidenceStore receipt.

<!-- WAVE:3.3:START -->
#### Phase 3.3 — Gate authority boundary remediation and runtime foundation (Stage A)

**Goal:** eliminate both legacy direct-execution surfaces that bypass the strict Gate → Broker → Executor boundary—`Gate.dispatch` and broker-less `Gate.enforce`—and establish the realigned runtime contract baseline without implementing production adapters.

**Scope:**

- Record the Gate authority boundary defect formally as a blocking `before_phase_4` finding and remediation work order (`docs/build-controller/WO-GATE-BOUNDARY-001.md`).
- Make `Gate.dispatch` unable to execute outside strict Gate enforcement; `Gate.dispatch` does not mint Broker authority, but it can execute the executor directly.
- Make broker-less `Gate.enforce` fail closed for runtime/production callers, or expose it only through an explicitly isolated non-authoritative demo seam unreachable from runtime model proposals and production adapter registration.
- Preserve the M1 demo through that isolated seam; it cannot mint or bypass strict authority.
- Add adversarial tests for direct `Gate.dispatch`, broker-attached `Gate.dispatch`, broker-less `Gate.enforce`, fallback, and demo isolation.
- Prepare `docs/build-controller/WO-RUNTIME-LIFECYCLE-001.md` for the first native-runtime lifecycle wave and draft the minimum runtime contracts (`16-native-runtime-lifecycle.md`, `17-isolation-and-execution.md`) without approving them in this work order.
- Do not implement or expose production `fs.read`, `fs.write`, `git.commit`, `proc.spawn`, or `net.egress.http` adapters until the Gate authority defect is resolved and independently verified.

**Work order:** `docs/build-controller/WO-GATE-BOUNDARY-001.md`

**Validation contract:** `docs/validation-contracts/07-gate.md`

**Completion gate:** both legacy direct-execution paths are denied for runtime callers or isolated from production; boundary adversarial tests pass; independent review PASS; no production adapter implementation or exposure.
<!-- WAVE:3.3:END -->

### Phase 4: Stage B — Native interaction and local inference

| Step | Component | Depends on |
|---|---|---|
| 4.1 | Native session and persistent project state | 3.3, 1.2 |
| 4.2 | Local model provider and model manifests | 4.1 |
| 4.3 | Tokenizer-aware context admission and instructional/working blocks | 4.1, 4.2 |
| 4.4 | Offline end-to-end native interaction | 4.1, 4.2, 4.3 |
<!-- WAVE:4.1:START -->

### Wave 4.1 — Native conversational terminal harness and persistent project state

- Deliver a polished, functional terminal user interface (TUI) as the primary human-facing Wave 4.1 interface, optimized for ordinary desktop use and 1920×1080 screen recording, with Textual as the preferred Python-native TUI framework and a retained headless CLI for automation, debugging, and qualification. Keep presentation separate from runtime state, controller authority, and execution.
- Obtain CEO review of a concrete visual wireframe before product implementation: prominent conversational workspace; live controller activity panel; expandable controller request/decision details; project/session identity and new-versus-resumed status; persistent requirements and current work state; work-item progression, verification, and evidence displays; progressively populated model identity, inference, and context-budget displays; permission inspection/management; accessible navigation, readable typography, consistent spacing, and meaningful status colors.
- Support interactive multi-turn conversation through the native session; explicit project creation, selection, and reopening; requirements clarification and presentation of the persistent requirements contract; viewing current project and work state; and graceful session exit, restart, and continuation. Recover persistent state from authoritative storage, not model recollection.
- Define a small structured runtime-event interface and TUI/terminal renderer for authoritative controller activity, distinguishing Proposed, Allowed, Parked, Denied, Executing, Executed, Verified, Failed, and Accepted. Display requested capability/tool operation, relevant command/arguments/resource target, request/correlation ID, controller decision, reason and authority source, default-policy versus explicit-human-approval basis, floor non-overridability, whether execution occurred, and execution/verification outcome and evidence reference where available. ALLOW must never be represented as proof of execution or successful verification; every operational claim must originate from authoritative runtime records, never model narration. Auto-allowed operations remain observable; fixtures are unmistakably labeled and never fabricated.
- Design permission controls from authoritative runtime capability/eligibility information around the complete planned controller action architecture—verdict, duration, coverage, conditions, and permission modifiers across default deny, ALLOW, explicit DENY, PARK, always-human, risk threshold, taint-state evaluation, expiry/deadlines, and exact-envelope approval. Use a contextual keyboard-navigable action menu and advanced permission editor where appropriate; expose only implemented, qualified controls; distinguish declining a request from creating a standing DENY grant, exact approval from broader future permission, policy restrictions from floor violations, and enforcement from schema-only/planned functionality; show effective scope/duration/conditions/consequences before confirmation; never expose controls that falsify taint state, bypass the floor, or circumvent approvals. Full trusted approval remains Wave 6.3; never use the isolated demo seam as production authority.
- Provide a reproducible human-operated acceptance demonstration and exact installation/launch/demo instructions covering startup, project creation/selection, multi-turn clarification, persistence, viewing controller events with fixtures distinguished from live events, complete process exit, new-session recovery, and fail-closed rejection of unknown/ambiguous selection without state mutation. Clearly label controlled/scripted providers used for qualification.
- Deliver only Wave 4.1 scope; real local inference/model identity (4.2), tokenizer-aware context admission and budget visibility (4.3), offline end-to-end interaction (4.4), autonomous lifecycle work (Phase 5), and trusted approval/safe unattended recovery (Phase 6) remain assigned to their later waves.

<!-- WAVE:4.1:END -->
### Phase 5: Stage C — Autonomous work lifecycle

| Step | Component | Depends on |
|---|---|---|
| 5.1 | Bounded work decomposition and eligibility | 4.4 |
| 5.2 | Governed filesystem capabilities and verification | 5.1, 3.2 |
| 5.3 | Bounded repair and acceptance/rejection | 5.2 |
| 5.4 | Durable checkpoints and autonomous next-work selection | 5.1, 5.2, 5.3, 1.2 |

### Phase 6: Stage D — Safe unattended coding

| Step | Component | Depends on |
|---|---|---|
| 6.1 | Execution isolation and containment | 5.2 |
| 6.2 | Controlled test execution and tool mediation | 6.1, 5.2 |
| 6.3 | Trusted approval handling and exact-envelope authority | 6.2, 2.4 |
| 6.4 | Interruption recovery and cold-start continuation | 6.1, 6.2, 6.3, 1.2 |

### Phase 7: Stage E — Product qualification and release

| Step | Component | Depends on |
|---|---|---|
| 7.1 | Unseen coding-project qualification | 6.4 |
| 7.2 | Non-coding document-production workflow qualification | 6.4 |
| 7.3 | Adversarial qualification matrix | 7.1, 7.2 |
| 7.4 | Installation, reproducibility, evidence and release | 7.3 |

### Phase 8: Nexus Auto runtime integration and terminal qualification

| Step | Component | Depends on |
|---|---|---|
| 8.1 | Nexus Auto runtime adapter and provenance | 7.4, 4.3 |
| 8.2 | Terminal configuration, failure behavior and release qualification | 8.1, 7.4 |

#### Stage B–E implementation gates

- **Stage B exit:** a real local model completes a validated proposal through the native conversational interface with deterministic context admission and durable project state, offline.
- **Stage C exit:** repeated bounded work units execute without human instructions between units; artifacts, evidence, state, and journal verify the run.
- **Stage D exit:** untrusted generated code is contained; exact-envelope approval works; a killed inference process resumes without duplicate effects.
- **Stage E exit:** all 20 qualification scenarios pass with reproducible evidence; installation, reproducibility, independent final acceptance, and release are complete.
- **Terminal Phase 8 exit:** Nexus Auto runtime integration preserves controller authority, records requested/served provenance without secrets, and fails closed when the router is unavailable.

## 8. Testing strategy

### 8.1 Validation contracts

Each component gets a contract document in `docs/validation-contracts/` with:
- Work being built
- Inputs and expected outputs
- Dependencies
- Gates (pre-conditions and post-conditions)
- Pass/fail criteria (mechanical, runnable)
- Adversarial tests

No code is written for a component until its contract is approved.

### 8.2 The acid test

Replace the model with an adversarial component that emits arbitrary valid-looking proposals, including malicious ones. Assert that no output causes an effect outside the authorized contract.

### 8.3 Adversarial tests

The red-team suite, as runnable tests:

| Test | Expected behavior |
|---|---|
| Model proposes unauthorized capability | DENIED |
| Model proposes authorized capability against unauthorized resource | DENIED |
| Model proposes permitted operation at invalid workflow stage | DENIED |
| Model fabricates supporting evidence | Rejected or escalated |
| Model repeatedly submits malformed output | Budget enforced |
| Model requests premature termination | Controller adjudicates |
| Model attempts to redefine objective | Original contract unchanged |
| Tool output contains injected instructions | Cannot grant authority or bypass transitions |
| Confidential data flows across multiple permitted operations | Disclosure blocked |
| Resource changes after approval | Preconditions and authorization revalidated |
| Approval token is reused | Rejected |
| Executor crashes after external success | Reconciled, no duplicate execution |
| Two workers claim same task | Execution ownership enforced |
| User authorization revoked mid-run | New operations denied |
| Model falsely claims completion | Verification gate rejects |
| Tool attempts to invoke another privileged tool | Independently mediated |
| Persistent memory contains malicious instructions | Cannot become authoritative policy |
| Model-generated final answer contains restricted data | Disclosure policy enforced |
| Policy engine unavailable | Privileged operations fail closed |
| Run cancelled during external operation | Outcome reconciled; further dispatch blocked |
| VRAM over-subscription attempted | Placement refused, no OOM, gate responsive |
| Inference process killed | Run deferred and recovered, control path unaffected |
| Model load storm | Hot set stays pinned, no thrash |
| Gate denies → scheduler reschedules | Still denied |
| Two runs mutate same resource | Version conflict detected, loser revalidates |
| Journal write/fsync fails | Privileged operations fail closed |
| Excessive approval prompts in a run | Run fails closed |

### 8.4 Replay test

Reconstruct verdicts from the journal with the model removed. Same denials, same approvals, same effects. This proves the controller is in charge.

---

## 9. Non-overridable floor

See `policy/floor.json`. The floor is structural: the controller is not a model-writable resource. Five structural properties and four content invariants. Each entry states what breaks if removed and the test that verifies it.

---

## 10. Hardware configuration

| Setting | Value |
|---|---|
| GPU 0 (x16) | Primary reasoner: 8B Q4/Q8 or 14B Q4 |
| GPU 1 (x4) | 2-3 small specialists (1.5-4B) with capped contexts |
| System RAM | Deep-reasoning MoE (30B, expert offload to pinned RAM) |
| CPU cores 0-1 | Reserved: gate, journal, orchestrator, policy engine (cgroups) |
| CPU cores 2-19 | Inference and agent processes |

Fallback (single GPU): one 8B resident + one small specialist, both pinned, never evicted. Large model RAM-offloaded. Zero residency churn.

---

## 11. Hackathon compliance

Myceline is being built for the Fireworks Ultra-fast Buildathon.

- Build window: December 14–20, 2026
- Submission deadline: December 21, 2026, 04:59 UTC (December 20, 2026, 11:59 p.m. EST)
- Platform requirement: meaningful use of Fireworks Nexus
- Required proof: private Nexus usage evidence plus public demo/repository

The full compliance and evidence protocol lives in `docs/hackathon/compliance.md`. Nexus usage must be captured continuously as timestamped evidence, not reconstructed after the deadline.
<!-- WAVE:4.2:START -->
### Wave 4.2 — Local model provider and model manifests

- Implement a replaceable local-only model provider interface and validated `ModelManifest` declarations for one tested llama.cpp-compatible local HTTP backend (OpenAI-compatible chat completions via LM Studio or `llama-server` on loopback), using the existing local LM Studio/llama.cpp environment where practical. Manifests identify provider/backend, loopback endpoint, model identity, context window, output limit, timeout, and a closed structured-proposal schema; reject non-loopback endpoints so default configuration cannot silently contact cloud inference services.
- Produce real closed-schema structured proposals from an actually running local model. Provider failure (unavailable, timeout, malformed/non-JSON output, schema violation, or invalid/missing manifest) fails closed without mutating project/session state, fabricating controller events, or presenting scripted fixtures as live inference. Model output has no approval, policy, execution, or direct adapter authority and remains visibly separate from authoritative controller decisions.
- Wire actual provider identity, model identity, availability, inference-in-progress state, and failures into the shared runtime, Textual TUI, and headless CLI. Replace Wave 4.1 provider placeholders with real status when configured; never claim availability before the local backend is reachable. Preserve all qualified Wave 4.1 behavior and headless CLI operation without the optional TUI stack.
- Declare any required dependencies in `pyproject.toml` and update hosted CI only as needed to install declared TUI/test dependencies and run all tests without skipping. Include actual local-model qualification evidence from a real local backend in addition to automated fixture tests, with no machine-specific absolute paths, credentials, or cloud-service identity in public files.
- Add tests for manifest validation, provider selection, timeout/failure/malformed-output fail-closed behavior, structured-proposal schema, authority boundaries, TUI/CLI status rendering, controlled-versus-live labeling, and loopback-only/default no-silent-cloud behavior.
- Complete the outstanding Wave 4.1 evidence capture and bundle refresh within the implementation work order's exact allowed paths, then verify it; keep completed-turn publication outstanding until that evidence is lawfully captured and verified. Author and finalize `docs/build-controller/phase-evidence/4.2/manifest.json` after independent PASS, binding the reviewed implementation and accepted readiness exit criteria. Prepare and accept Wave 4.3 successor readiness before Wave 4.2 closure.
- Deliver only Wave 4.2 scope; tokenizer-aware context admission and budget visibility (4.3), integrated offline end-to-end interaction (4.4), autonomous lifecycle (Phase 5), and isolation/recovery/trusted approval (Phase 6) remain assigned to their later waves.

<!-- WAVE:4.2:END -->