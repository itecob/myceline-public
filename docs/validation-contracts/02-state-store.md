# Validation Contract 02 — State Store

**Component:** State Store
**Phase:** 1.2
**Depends on:** 01-journal
**Status:** Approved — 2026-12-15

---

## Work

A versioned store of current workflow state. Single writer per state object. All mutations are compare-and-swap on the object's version. Every accepted mutation produces a corresponding journal entry. Parallel branches own separate state objects; the join is a single-writer event.

## Inputs

| Input | Type | Source |
|---|---|---|
| `object_id` | string | orchestrator |
| `expected_version` | integer | caller (must match current) |
| `new_state` | structured record | orchestrator |
| `principal` | string | gate (the writer's identity) |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| accepted write | new version = expected + 1 | atomic; exactly one writer wins per version |
| rejected write | `CONFLICT` with current version | no mutation occurred |
| journal entry | one per accepted write | written before the write is reported successful |
| readable state | structured record + version | survives process restart |

## Dependencies

- Journal (01) — every accepted mutation journals before commit
- A durable key-value store or embedded database with atomic compare-and-swap

## Gates

**Pre-conditions:**
- `object_id` exists
- Caller holds the write capability for this object (not merely read)
- Journal is writable (fail closed if not)

**Post-conditions:**
- `version` incremented by exactly 1
- Journal contains the transition with `prev_version` and `new_version`
- No other writer observed the intermediate state

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | CAS with correct version succeeds | write with matching version; assert new version |
| P2 | CAS with stale version fails | write with old version; assert `CONFLICT`, assert no mutation |
| P3 | Exactly one of two concurrent writers wins | 100 trials with two racing writers; assert exactly one success each trial |
| P4 | State survives restart | write, restart process, read back; assert version and content |
| P5 | Every accepted write has a journal entry | write N times; assert N journal entries with matching versions |
| P6 | Parallel branch state is isolated | two branches write different objects concurrently; assert no cross-contamination |
| P7 | Join is single-writer | two branches attempt to write the join object; assert exactly one succeeds |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Stale writer attempts commit after a newer write | rejected with `CONFLICT` |
| A2 | Two workers claim the same work item | one wins; the other gets `CONFLICT` and must re-read |
| A3 | Journal unavailable | write fails closed; state unchanged |
| A4 | Writer without write capability attempts mutation | denied before reaching the store |
| A5 | Forged version number (skip ahead) | rejected; versions must be contiguous |
| A6 | Model process attempts direct state mutation | denied — no route to the store except through the gate |

## Out of scope

- Multi-region replication
- State migration/versioning of the schema itself (later)
