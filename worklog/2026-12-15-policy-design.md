# 2026-12-15 — Policy design and architecture decisions

## Context

Initial design session. Established the architecture, terminology, policy model, and build plan. No code written.

## Decisions

### D1: Terminology locked

Controller = access-control subsystem (policy engine + gate + broker).
Gate = enforcement point.
Coordination plane = everything that decides and cannot act.
Validator, evaluator, orchestrator, scheduler are distinct roles within it.
No umbrella use of "controller."

### D2: Model has a mouth, not hands

Model output is a closed-schema proposal. Ambiguity = rejection, never interpretation. The model cannot terminate, suspend, or expand scope.

### D3: Single writer per state object, not per run

Fork/join for parallel branches. Each branch owns its own state. Join is a single-writer event. Many runs concurrently. Work items use claim + lease + idempotent completion.

### D4: Gate consults state machine directly

State must equal expected. Transition commits as compare-and-swap. Re-validation at dispatch (TOCTOU protection).

### D5: Journal design

Append-only, hash-chained, segment-rotated. Corrections are new entries that supersede. Never edits. Accounting metaphor: the journal is immutable.

### D6: Power of Ten applied

Gerard Holzmann's rules mapped to the agentic framework. Rule 4 (60-line functions) doubles as context budgeting for small models. **Correction 2026-12-16:** the original claim "All ten rules enforced mechanically" was overstated. Some rules are mechanically checked (tests, JSON validation, bounds, fail-closed checks); others are review-enforced adaptations of the original NASA rules. This is not a claim of literal NASA compliance.

### D7: Decision fatigue addressed

Presets cover ~80% of capabilities. Uncovered runs in observe mode. Generated review bundles for approval. Target 5-10 human decisions per week. The system presents data, not recommendations.

### D8: No bash in MVP

Capability boundary drawn where risk is uniform. Bash fails this test. Offer constituent capabilities (fs.read, fs.write, proc.spawn with allowlisted binaries, git.*).

### D9: Floor is structural

The controller is not a model-writable resource. Five structural properties + four content invariants. Each states what breaks if removed.

### D10: HITL is the human's judgment of the validator

Risk threshold, sample rate, always-human are controller settings. HITL on/off is separate. Sample rate never zero. The system surfaces a validator report; the human decides.

### D11: Parked requests, not blocked models

When a verdict is PARK, the canonical envelope is parked, the model is released to continue other work. Human answers later. Original envelope is executed if approved. Model cannot re-issue the same request to circumvent the wait.

### D12: Permission model

Verdict × duration × coverage × condition. Permissive-by-default and restrictive-by-default are different postures — not redundant. Deny-by-default is the security standard. Consent cannot exceed the task contract or the floor. "Always" defaults to narrowest useful coverage.
