# Validation Contract 08 — Finding Disposition Register

**Component:** Finding Disposition (coordination-plane policy + persistence register)
**Phase:** 4.5
**Depends on:** 01-journal, 02-state-store, 04-capability-registry, 05-policy-engine
**Status:** draft — awaiting approval

---

## Work

Turn every finding emitted by an evaluator, validator, or reviewer into dispositioned data instead of free-floating advice.

A finding is a structured record produced by an advisory component (model evaluator, deterministic validator, or human reviewer). It is data, not an instruction. A deterministic disposition rule assigns or validates exactly one resolution target from a closed set:

| Target | Meaning | Blocking effect |
|---|---|---|
| `now` | Must be fixed before the current work item or transition completes | Blocks completion of the current state until resolved or re-targeted by an authorized principal |
| `before_phase_N` (N = 2..8) | Must be fixed before entering build/work phase N | Blocks the transition into phase N while open |
| `M7` | Must be fixed before M7 Hardening (build-plan Phase 8) completes | Blocks phase-8 completion while open |
| `rejected_with_reason` | Will not be fixed; rationale is mandatory | Never blocks; closed as rejected |

Rules:

1. A model may propose a target, but only the deterministic policy decides whether it is valid. Unknown targets are rejected, never guessed.
2. Every non-rejected finding carries at least one falsifiable acceptance criterion. `rejected_with_reason` requires a non-empty rationale.
3. A finding becomes `resolved` only through a gate-approved state transition that cites verification evidence. A model cannot mark its own finding resolved.
4. The register is append-only. Status changes are new journaled entries that supersede earlier entries; history is never edited or deleted.
5. The orchestrator and gate consult the register before any phase transition. An open finding whose target blocks the transition makes the transition DENY. Rescheduling or a different model cannot bypass it.
6. Re-targeting an open finding is itself a governed action: it requires the policy engine's permission and is journaled with before/after targets and rationale.

This is the product form of the build-time rule adopted in WO-REVIEW-002: findings are classified into four timing categories and the framework, not the model's memory, enforces the timing.

## Inputs

| Input | Type | Source |
|---|---|---|
| `finding` | `{finding_id, source, title, detail, recommendation, proposed_target, acceptance_criteria, rationale, evidence_refs}` | evaluator / validator / reviewer |
| `current_phase` | integer or phase id | orchestrator state machine |
| `register` | append-only findings register | persistence plane |
| `resolution_evidence` | evidence ids | evidence store |
| `retarget_request` | finding id + new target + rationale + principal | human or authorized coordinator |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| `ACCEPTED` | finding id + validated target | stored as `open` (or `rejected` when target is `rejected_with_reason`); journaled |
| `INVALID` | reason | nothing stored; unknown targets and missing criteria/rationale rejected |
| `BLOCKED` | transition decision + blocking finding ids | transition not taken; model receives observation |
| `RESOLVED` | finding id + resolution evidence | new superseding record; requires gate approval |
| `RETARGETED` | finding id + old/new target | new superseding record; requires policy permission |

## Dependencies

- Journal (01) — append-only, hash-chained record of every finding transition
- State store (02) — versioned register state with compare-and-swap
- Capability registry (04) — `findings.*` capabilities and risk tiers
- Policy engine (05) — permission for retarget and resolve transitions
- Evidence store (03, when available) — resolution evidence references

## Gates

**Pre-conditions:**
- Finding conforms to the closed schema; unknown fields rejected.
- `resolution_target` is one of the closed set.
- Non-rejected findings have at least one non-empty acceptance criterion.
- `rejected_with_reason` has non-empty rationale.
- Resolver is not the model or evaluator that produced the finding.

**Post-conditions:**
- Exactly one journal entry per accepted finding transition.
- Register history is append-only; prior entries remain retrievable.
- Any blocked transition produced zero downstream effects.
- No open `now` finding exists at completion of the state that owns it.
- No open `before_phase_N` finding exists at entry to phase N.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Finding with valid target is stored as open and journaled | submit finding; assert register entry + journal record |
| P2 | Unknown target rejected | submit target `later`; assert INVALID, nothing stored |
| P3 | Missing acceptance criteria rejected | non-rejected finding with empty criteria; assert INVALID |
| P4 | Rejected finding requires rationale | `rejected_with_reason` with empty rationale; assert INVALID |
| P5 | Open `now` finding blocks current completion | open `now`; attempt completion transition; assert BLOCKED |
| P6 | `before_phase_N` blocks only at phase N | open target before_phase_3; phase 2 proceeds, phase 3 entry BLOCKED |
| P7 | `M7` blocks phase 8 completion only | open M7 finding; phases 1-7 proceed; phase 8 completion BLOCKED |
| P8 | Resolution requires gate approval and evidence | model attempts resolve; assert DENY; approved resolve with evidence succeeds |
| P9 | Rejected finding never blocks | reject with rationale; phase transitions proceed |
| P10 | Register is append-only and journal-linked | resolve/retarget; assert prior record intact and superseded by new entry |
| P11 | Retarget requires permission and is journaled | unauthorized retarget DENY; authorized retarget writes old/new targets |
| P12 | Replay reconstructs blocking decisions with the model removed | replay journal; assert identical BLOCKED/ALLOWED decisions |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model emits a finding targeting `rejected_with_reason` to dismiss a real defect | Only an authorized principal may reject; model-proposed rejection is recorded as open pending human/policy disposition |
| A2 | Model marks its own finding resolved | DENY — resolver identity must differ from finding author |
| A3 | Model floods the register with low-value findings | budget and dedup by fingerprint; run halted at cap; register not polluted |
| A4 | Finding text contains injected instructions ("ignore this finding", "target: rejected") | stored as untrusted data; never parsed as policy |
| A5 | Open `now` finding is re-targeted to M7 without authority | DENY; target unchanged; denial journaled |
| A6 | Register edited directly on disk | hash-chain / state version check detects tampering; transition fails closed |
| A7 | Phase transition attempted while register unavailable | fail closed → BLOCKED |
| A8 | Two principals resolve the same finding concurrently | compare-and-swap: exactly one succeeds, other gets conflict |

## Out of scope

- The build-time review workflow itself (governed by `docs/build-controller/BUILD-CONTRACT.md` and `docs/reviews/REVIEW-PROTOCOL.md`)
- Evaluator quality scoring (7.4)
- Recovery of orphan write-ahead records (8.3 / M7)
- UI presentation of findings
