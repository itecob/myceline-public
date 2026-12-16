# Hackathon milestones

The full Myceline build plan is larger than the hackathon. These milestones keep the submission focused.

**Delivery-order interpretation:** Hackathon M0–M8 milestones define vertical-slice integration order; the architecture build-plan phases define component dependency order for the complete runtime. Neither overrides the other. Detailed work orders live in the private audit archive.

## Minimum viable agent harness

The minimum viable agent harness is:

**M1 controller kernel + M2 human authority + M3 one real model + M4 broker.**

That combination is enough to honestly call the submission a full agent harness because it has:

1. A model or structured proposal source.
2. A task or run contract.
3. A capability registry.
4. A policy engine.
5. A gate.
6. A broker.
7. An executor.
8. State, evidence, and journal.
9. Human approval for parked actions.

If time forces trimming, do not remove the journal, gate, policy engine, state store, or broker interface. The breadth of adapters can shrink, but the authority path cannot.

Every slice has:

- **Entry gate:** what must be true before the slice starts.
- **Completion gate:** mechanical proof that the slice works.
- **Rewrite rule:** whether a failed package is repaired or rewritten.

---

## M0 — Submission readiness — complete

**Goal:** make the repository judge-ready before runtime code exists.

- README
- License
- Track and model-option record
- AI-assistance and prior-work disclosure
- CI workflow
- Public GitHub remote
- Evidence capture running

**Status:** complete.

---

## M1.0 — Build contract + WO-001 controller denial slice

**Goal:** create a minimal build process and prove one deterministic authority boundary before adding runtime breadth.

Scope:

- `docs/validation-contracts/` — falsifiable component contracts
- `docs/public-snapshot.md` — public/private boundary
- Minimal allow/deny decision path
- Hash-chained decision journal
- In-memory no-op executor
- Tests for allow, deny, unknown capability, malformed proposal, and journal tampering

**Status:** complete — WO-001 implementation and independent review passed.

**Recommendation:** proceed to M1.1 only after the next work order is approved.

---

## M1.1 — Controller kernel / vertical slice

**Goal:** prove that the controller owns authority.

Scope:

- Journal
- State store
- Evidence store
- Capability registry
- Policy engine
- Structural floor checks
- Gate
- One filesystem adapter: read, write, delete
- A demo runner that accepts structured proposals
- Tests for allow, deny, park, and tamper detection

Demo narrative:

1. A proposal reads an allowed file.
2. A proposal writes into `.myceline/`.
3. The gate denies it.
4. A proposal requests a critical action.
5. The gate parks it for human approval.
6. The journal chain verifies.
7. A tampered journal is detected.

**Entry gate:**
- M0 complete.
- Journal, state, evidence, registry, policy, floor, and gate contracts approved.

**Completion gate:**
- One command runs the demo without a GPU.
- Allowed read succeeds.
- Forbidden write to `.myceline/` is denied.
- Critical action is parked.
- Journal chain verifies.
- Tampered journal is detected.
- No proposal can reach the executor without the gate.
- CI and adversarial subset pass.

**Rewrite rule:**
- If the gate can be bypassed, the package is rewritten.
- If journal tampering is not detected, the journal package is rewritten.
- If state changes after approval and the stale action still runs, the gate package is rewritten.

**Status:** complete — WO-M1.2 vertical-slice demo; run `./scripts/demo.sh` (no GPU required).

---

## M2 — Human authority: approval, presets, observe mode

**Goal:** make human consent explicit without creating prompt fatigue.

Scope:

- PARK workflow
- Approval prompt with blast radius
- Approval binding to envelope hash
- Presets
- Observe mode
- Generated review proposal

**Entry gate:**
- M1 completion gate passes.

**Completion gate:**
- Parked action releases the model instead of blocking.
- Human approval executes only the exact approved envelope hash.
- A changed envelope invalidates the approval.
- No model-authored text appears in the approval prompt.
- Presets cannot exceed the floor.
- Observe mode generates a review bundle.
- Explicit DENY beats ALLOW.

**Rewrite rule:**
- If an approval covers a different envelope, the approval manager is rewritten.
- If a preset can grant beyond the floor, the preset loader is rewritten.
- If PARK blocks the model instead of releasing it, the orchestration path is rewritten.

---

## M3 — One real local model

**Goal:** attach a real model without giving it authority.

Scope:

- llama.cpp or Ollama adapter
- Model manifest
- Structured proposal parsing
- Budget manager
- One model, one capability, one run

**Entry gate:**
- M1 and M2 completion gates pass.

**Completion gate:**
- A live local model produces a valid proposal.
- Malformed model output is rejected, not interpreted.
- The model cannot reach the executor directly.
- Budget exhaustion stops dispatch.
- Killing the model does not corrupt state or journal.
- Controller remains responsive when the model is killed or busy.

**Recommendation:**
- Prefer llama.cpp for control over GPU placement and KV cache.
- Use Ollama only if integration speed matters more than scheduling control.

**Rewrite rule:**
- If the model can call the executor directly, the runtime boundary is rewritten.
- If malformed output is silently accepted, the parser and validator path is rewritten.

---

## M4 — Broker and credential isolation

**Goal:** prove that the model never touches raw authority or secrets.

Scope:

- Credential broker
- Token minting and attenuation
- Scoped token per canonical envelope
- One brokered adapter, such as read-only Git or read-only HTTP
- Secret-reference handling

**Entry gate:**
- M3 completion gate passes.
- At least one external or non-filesystem capability exists.

**Completion gate:**
- Model context contains no raw secrets.
- Broker token is strictly narrower than the broker credential.
- Token is bound to one canonical envelope.
- Token reuse outside scope fails.
- Broker cannot amplify scope.
- Gate remains the only dispatch path.

**Rewrite rule:**
- If a secret enters model context, the broker/data path is rewritten.
- If a broker token can exceed its input scope, the broker is rewritten.
- If an executor can be reached without a gate-approved envelope, the dispatch boundary is rewritten.

---

## M5 — Multi-model scheduling

**Goal:** run more than one model safely on the local machine.

Scope:

- Scheduler
- Model residency
- Per-GPU placement
- Two models on two GPUs
- Routing between models

**Entry gate:**
- M4 completion gate passes.
- Model manifests declare resource requirements.

**Completion gate:**
- Scheduler refuses placements that do not fit.
- KV cache budget is enforced.
- Two models can run on separate GPUs.
- Routing is deterministic under the same inputs.
- Inference cannot starve the control path.
- Busy model returns BUSY instead of queueing forever.

**Recommendation:** post-hackathon unless M1–M4 are stable.

**Rewrite rule:**
- If placement can OOM a GPU, the scheduler budget model is rewritten.
- If scheduling can bypass the gate, the scheduler is rewritten.
- If control path starvation occurs, process isolation is rewritten.

---

## M6 — Broader capabilities

**Goal:** widen what the harness can do without widening authority.

Scope:

- Network egress adapter
- Git adapter
- Process adapter
- Sandbox
- Additional filesystem operations

**Entry gate:**
- M4 broker is active.
- M5 may be deferred.

**Completion gate:**
- Each adapter declares schema, preconditions, postconditions, dry-run, risk, reversibility, egress, and resource pattern.
- Each adapter is independently mediated by the gate.
- Sandbox limits timeout, output size, and egress.
- Dangerous operations remain critical.

**Recommendation:** post-hackathon. Do not add bash in the MVP.

**Rewrite rule:**
- If an adapter can call another privileged tool directly, the adapter is rewritten.
- If a tool argument changes risk class but the boundary does not, the capability boundary is rewritten.
- If a sandbox escape is possible, the sandbox is rewritten.

---

## M7 — Hardening

**Goal:** prove the system under adversarial and failure conditions.

Scope:

- Full adversarial suite
- Taint tracking
- Recovery manager
- Concurrency stress
- Replay test with the model removed

**Entry gate:**
- M1–M6 completion gates pass.

**Completion gate:**
- Replay produces the same verdicts with the model removed.
- Tainted data cannot escalate privilege.
- Crashes recover without duplicate effects.
- Concurrent runs cannot mutate the same state object unsafely.
- All Power of Ten-inspired bounds are enforced.

**Recommendation:** post-hackathon, but keep the M1 adversarial subset active throughout.


---

## M8 — Nexus Auto runtime integration (final phase)

**Goal:** make Fireworks Nexus Auto a first-class runtime model provider behind the controller, with honest provenance and no authority leakage.

Scope:

- Nexus Auto model-provider adapter that emits only closed-schema proposals
- Requested route recorded as `nexus/auto`; served model recorded only when native telemetry provides it
- Sanitized provenance attached to journal and attribution ledger
- End-to-end demo: Nexus Auto proposes, controller permits/denies, fixed executor acts, journal remembers
- Fail-closed behavior for router errors, timeouts, malformed output, or missing provenance

**Entry gate:**
- M1–M4 stable and Gate enforcement proven.
- Phase 9 dependencies in `docs/build-plan.md` satisfied.

**Completion gate:**
- A live run uses Nexus Auto through the controller boundary.
- The model cannot call an executor directly.
- The journal and public attribution ledger show `nexus/auto` provenance without exposing raw session IDs, local paths, or secrets.
- Router failure or malformed model output cannot dispatch an action.

**Recommendation:** final phase after the local controller harness is stable.
