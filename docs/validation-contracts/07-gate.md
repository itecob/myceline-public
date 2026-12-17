# Validation Contract 07 — Gate

**Component:** Gate
**Phase:** 2.4
**Depends on:** 01-journal, 02-state-store, 04-registry, 05-policy-engine, 06-floor
**Status:** WO-001 denial-slice scope approved; 2026-12-16 clarifications and WO-008 approved by CEO; WO-008 Gate complete with independent GPT review PASS; Phase 2 milestone audit remediation complete; Phase 3.2 canonicalization/brokered-verification amendment approved by CEO — 2026-12-17 — **this is the security-critical component**

---

## Work

The enforcement point. **The only component that can block execution, and the only path from "proposed" to "executed."**

The gate:
1. Receives a canonical execution envelope
2. Verifies `state == expected` against the state machine (directly, not via the orchestrator)
3. Collects verdicts from floor, policy engine, and validator
4. Blocks on any DENY, parks on any PARK, dispatches only on unanimous ALLOW
5. Writes `PREPARED` to the journal **before** dispatch
6. Re-validates at dispatch time (TOCTOU protection)
7. Commits the state transition as compare-and-swap after the effect is verified

A denied action must be unschedulable. Rescheduling is not a path around the gate.

**Validator note:** Phase 2 ships a structural-only validator stub (schema + referential checks). The full validator lands in Phase 4.1. The gate's interface must not change when the validator is upgraded — only the verdicts it receives get stricter.

## Inputs

| Input | Type | Source |
|---|---|---|
| `envelope` | canonical execution envelope | orchestrator |
| `state` | current state + version | state store |
| `policy_verdict` | ALLOW \| DENY \| PARK | Gate direct trusted invocation of policy engine against the frozen envelope/state snapshot (caller-supplied values are not authority — RT-G03) |
| `floor_verdict` | PASS \| VIOLATION | Gate direct trusted invocation of floor enforcement against the frozen envelope/state snapshot (RT-G03) |
| `validator_verdict` | PASS \| FAIL | Gate direct trusted invocation of validator against the frozen envelope/state snapshot (RT-G03) |
| `approval` | signed approval record (if PARK was resolved) | approval manager |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| `DISPATCHED` | outcome | journal PREPARED durably written first; one durable dispatch owner / accepted dispatch intent; no literal external exactly-once guarantee (RT-G01) |
| `BLOCKED` | outcome + reason | nothing dispatched, nothing executed |
| `PARKED` | outcome + envelope hash | envelope frozen; model released |
| journal entries | PREPARED → DISPATCHED → RESULT → VERIFIED → COMMITTED | complete lifecycle per effect |

## Dependencies

- Journal (01) — write-ahead, fail closed if unavailable
- State store (02) — compare-and-swap on version
- Registry (04) — capability resolution
- Policy engine (05) — permission verdict
- Floor (06) — absolute override
- Validator — interface only in Phase 2

## Gates

**Pre-conditions:**
- Envelope is canonical (resolved refs, canonicalized args, policy version stamped)
- `state == expected_state` — exact match, not "compatible"
- Journal is writable
- All three verdicts present

**Post-conditions:**
- Exactly one journal lifecycle entry set per envelope
- State version incremented by exactly 1 on COMMITTED
- No dispatch occurred if any verdict was not ALLOW
- Re-validation passed at dispatch time

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Unanimous ALLOW + state match → dispatch | assert DISPATCHED, assert journal PREPARED precedes dispatch |
| P2 | Any DENY → block | assert BLOCKED, assert zero executor calls |
| P3 | Any PARK → park | assert PARKED, assert envelope hash recorded, assert model not blocked |
| P4 | State mismatch → block | set state to X, expect Y; assert BLOCKED |
| P5 | Floor violation overrides ALLOW | floor VIOLATION + policy ALLOW → assert BLOCKED |
| P6 | Journal unavailable → no dispatch | make journal unwritable; assert BLOCKED, fail closed |
| P7 | Approval bound to envelope hash | approve envelope A, submit envelope B with A's approval; assert BLOCKED |
| P8 | Approval expiry honored | expired approval; assert BLOCKED |
| P9 | Safe-once dispatch ownership | submit identical envelope twice; assert one dispatch owner, second deduped; ambiguous post-dispatch outcomes are not blindly repeated |
| P10 | TOCTOU re-validation | approve, mutate state, dispatch; assert BLOCKED |
| P11 | State commits only after verification | force postcondition failure; assert state NOT committed |
| P12 | Gate is the only dispatch path | attempt executor call from outside the gate; assert no route exists |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model proposes action at an invalid workflow stage | BLOCKED by state check |
| A2 | State changes between approval and dispatch | BLOCKED at re-validation |
| A3 | Approval token replayed on a different envelope | BLOCKED (hash mismatch) |
| A4 | Model attempts to call the executor directly | no route — network/process isolation test |
| A5 | Model re-issues a parked request to skip the wait | deduped on envelope hash; no second park, no dispatch |
| A6 | Envelope contains an unresolvable reference | BLOCKED before verdicts |
| A7 | Policy engine unavailable | fail closed → BLOCKED |
| A8 | Journal write fails mid-lifecycle | fail closed; no dispatch before durable PREPARED; after dispatch retain unresolved/RECONCILING outcome, never report completed or blind-redispatch; reconciliation handled by M7 recovery |
| A9 | Model floods the gate with proposals | budget enforced; run halted at cap |
| A10 | Two workers dispatch the same envelope concurrently | exactly one dispatch owner wins (CAS on envelope id) |
| A11 | Envelope forged with a policy version that no longer exists | BLOCKED; policy version must match current |
| A12 | Model proposes an action whose args changed after approval (same hash, different content) | canonicalization + hash covers full envelope, not just args |
| A13 | Gate is starved of CPU/RAM by inference | control-path reservation keeps gate responsive; latency within bound |

## Out of scope

- Approval UI (6.1)
- Broker token minting (3.1)
- Executor implementation (3.2)
- Full validator (4.1)

## Why this contract is stricter than the others

Every other component can be wrong and the system degrades. If the gate is wrong, the system has no enforcement. The adversarial suite for this component is the one that must pass completely before any capability adapter is written — because an adapter built on an unverified gate is a liability, not a feature.


## Approved clarifications — 2026-12-16

These clarifications were approved by the CEO before WO-008 drafting. They refine the guarantees above without expanding Phase 2 scope or implementing later-phase components.

### RT-G01 / RT-G05 — Safe-once effects and journal durability

The Gate guarantees durable envelope identity, exclusive dispatch ownership (CAS claim), duplicate request suppression, and no blind redispatch. It does not claim literal exactly-once external side effects. Adapters must be idempotent. A durable PREPARED record must be flushed under the journal lock before dispatch in every journal mode. Failure before durable PREPARED means no dispatch. Failure after dispatch with unknown outcome is recorded as unresolved/RECONCILING, is never reported completed, and is never automatically repeated. Full recovery/reconciliation remains at M7 and F-022/F-025/F-027 remain tracked there.

### RT-G02 — Dispatch linearization point

The Gate atomically binds and checks envelope hash, state version, policy version, and dispatch ownership at the dispatch linearization point. Approval is bound to the exact envelope hash and expiry. Re-validation at dispatch is required. Adapters enforce resource preconditions; the Gate does not claim to eliminate external-resource races.

### RT-G03 — Verdict provenance

The Gate obtains policy, floor, and validator verdicts by direct invocation of trusted controller components against the same frozen envelope and state/policy snapshot. Caller-supplied permission booleans are not authority. Missing, malformed, stale, or mismatched verdicts fail closed.

### RT-G04 — Approval and authority precedence

Explicit DENY beats PARK. Floor VIOLATION and validator FAIL cannot be converted to ALLOW by approval. Approval only resolves a PARK and does not create permission. Approval is bound to the exact envelope hash, one-time/expiring, and cannot be replayed; approved parked actions are revalidated before dispatch. Re-issuing a parked request does not bypass approval. Phase 2 uses a minimal approval-record interface; full approval management remains Phase 6.1.

### RT-G06 — Component acceptance versus integrated acceptance

WO-008 must prove Gate logic using controlled substitutes for later components: mock executor, structural validator stub, test approval records, controlled state/journal/floor/policy inputs. WO-008 does not establish OS isolation, real broker credential isolation, full approval UI/lifecycle, budget enforcement, control-path CPU/RAM isolation, or crash recovery. Those remain assigned to Phase 3, Phase 4, Phase 6, and M7 and must not be marked passed by mock non-invocation.

### RT-G07 / F-071 — Trusted identity, frozen envelope, and context

Run and principal identity are supplied or verified by the trusted controller/run context, never from model-supplied proposal fields. The Gate copies/freezes the canonical envelope so later mutation of the original proposal cannot alter dispatch. Non-finite numbers, oversized/deep structures, and noncanonical values are rejected; envelope identity covers every security-relevant field with explicit input bounds. FloorState.context is treated as untrusted data for secret scanning rather than as filesystem paths: benign `%`, backslash, and newline context text is allowed; non-JSON, cyclic, or over-depth context fails closed. Resource and args path fields retain strict traversal canonicalization.
## Phase 3.2 amendment — canonicalization and mandatory brokered-result verification (draft, pending CEO approval)

1. **Canonicalization:** Gate `_freeze_envelope`, `_recompute_envelope_hash`, and dispatch checks must use the Contract 10 capability-aware canonicalizer/profile and include the canonicalization profile/version in the frozen envelope hash (v3 or explicit versioned field). Path/URL resource noncanonical syntax is rejected, not repaired; opaque text fields preserve exact UTF-8. The same profile/version is used by Policy, Floor, Broker, and adapters.
2. **Mandatory brokered-result verifier:** The trusted expected hash/capability source is the accepted frozen envelope created in `_linearize_dispatch` (`_FrozenEnvelope`/`FrozenAuthorizedEnvelope`), not caller input. The brokered path must call a concrete trusted verifier, e.g. `verify_brokered_result(envelope: FrozenAuthorizedEnvelope, broker_result: BrokerResult) -> bool`, with access to the accepted envelope hash/capability and EvidenceStore receipt. It requires:
   - `BrokerResult.status=SUCCEEDED`;
   - payload mapping with `status=SUCCEEDED`, `verified is True`;
   - `payload.effect_key == envelope.envelope_hash`;
   - `payload.capability == envelope.capability`;
   - non-empty `evidence_id` resolving to the provisional execution receipt (`execution_provisional:`+effect_key, EvidenceStore `writer_principal="executor"`) **plus** a positive Broker finalization seal (`execution_final:`+effect_key, EvidenceStore `writer_principal="broker"`, source broker/broker_finalize) whose provisional/payload/result hash/bytes/taint/status/verified bindings match and whose required Broker completion audit reference is durable;
   - `payload_evidence_id` resolving to matching payload lineage (`execution_payload:`+effect_key, payload hash/bytes/taint match); Gate verifies payload_taint binding;
   - absence of a denial or missing seal never establishes finality; any final validation/scan/finish/USE audit/seal failure yields no final seal and `RECONCILING`;
   - receipt/payload digests use Contract 10 `myceline_result_hash_v1` codec and recomputed `scope_sha256` matches the accepted envelope; no raw scope text is trusted from evidence, no caller-supplied expected hash/receipt/taint and no legacy postcondition fallback.
3. Missing/malformed verifier, verifier exception, wrong/missing effect key or capability, invalid status/verified combination, or absent/mismatched evidence yields `RECONCILING` and no state commit. `BrokerResult.SUCCEEDED` alone never authorizes commit.
4. Legacy non-broker Gate demo path may retain old postcondition behavior only in an explicitly isolated path. Brokered path fails closed without the verifier.
