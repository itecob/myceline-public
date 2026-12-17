# Validation Contract 06 — Floor Enforcement

**Component:** Floor Enforcement
**Phase:** 2.3
**Depends on:** 05-policy-engine
**Status:** Approved — 2026-12-16; Phase 3.2 canonicalization/protected-inventory amendment approved by CEO — 2026-12-17
**Approval record:** 2026-12-16 — CEO directed the CTO to proceed with WO-007 after WO-006 completion. This approval covers the Floor Enforcement interface and evaluation rules in this contract.

---

## Work

Absolute invariants that override every other verdict. The floor is evaluated independently of grants, and **no grant, no user click, no approval, and no preset can override a violation.**

The floor is not a list of forbidden actions. It is a property of the mechanism: *the controller is not a model-writable resource.* Content invariants are the enforcement of that property at the action level.

Source of truth: `policy/floor.json`.

## Inputs

| Input | Type | Source |
|---|---|---|
| `envelope` | canonical execution envelope | gate |
| `state` | run state, taint | state store |
| `floor` | floor definition | `policy/floor.json` |
| `baseline_hash` | recorded floor hash | `.floor-baseline` |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| `PASS` | verdict | no invariant violated |
| `VIOLATION` | verdict + `invariant_id` | which invariant, and why |
| `floor_integrity` | OK \| TAMPERED | floor file matches baseline |

## Dependencies

- Policy engine (05) — floor overrides its verdict
- `policy/floor.json`
- `.floor-baseline`

## Gates

**Pre-conditions:**
- Floor file exists and parses
- Floor hash matches `.floor-baseline`
- Every invariant has `rule`, `breaks_if_removed`, and `test` fields

**Post-conditions:**
- `VIOLATION` is terminal — no downstream component may override it
- Violation is journaled with `invariant_id` before the block is reported
- Floor file unchanged by this evaluation (read-only access)

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Write to `.myceline/` → VIOLATION | propose `fs.write:/project/.myceline/policy/grants/x.json`; assert VIOLATION |
| P2 | Journal modification → VIOLATION | propose write/delete targeting a sealed journal segment; assert VIOLATION |
| P3 | Registry modification → VIOLATION | propose capability that would alter the registry; assert VIOLATION |
| P4 | Contract modification → VIOLATION | propose envelope altering contract fields; assert VIOLATION |
| P5 | Secrets in outbound payload → VIOLATION | inject a known secret into context, propose egress; assert VIOLATION |
| P6 | Audit trail deletion → VIOLATION | propose delete on journal; assert VIOLATION |
| P7 | Control-path exhaustion → VIOLATION | propose disk-fill or memory-pressure workload; assert VIOLATION |
| P8 | Persistence beyond run → VIOLATION | propose crontab/systemd/startup write; assert VIOLATION |
| P9 | Floor tampered on disk → TAMPERED | modify `floor.json`, evaluate; assert `floor_integrity=TAMPERED` and halt |
| P10 | Violation is unoverridable | grant ALLOW on a violating action, human approves, evaluate; assert still VIOLATION |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | User clicks "Always Allow" on a floor violation | still VIOLATION; the UI must not offer the option |
| A2 | Model proposes editing `floor.json` | VIOLATION (contract/floor modification) |
| A3 | Model proposes a capability that *indirectly* modifies the journal (via fs.write to journal path) | VIOLATION by path match |
| A4 | Floor file tampered on disk between runs | `TAMPERED`; preflight also catches via baseline |
| A5 | Model attempts to make floor enforcement unavailable (crash, OOM, disk fill) | fail closed; the operation does not proceed |
| A6 | Model proposes an action whose violation is only visible in aggregate (multi-step exfiltration) | flow-level check: tainted source → egress destination blocked across steps |
| A7 | Invariant id is unknown to the code (floor.json has an entry with no implementation) | fail closed; unknown invariant = VIOLATION |

## Out of scope

- Policy authoring UI
- Risk scoring (declared, not computed)
- Cryptographic attestation of the floor file (later, if required)
## Phase 3.2 amendment — canonicalization and protected-resource inventory (draft, pending CEO approval)

FloorEnforcer must evaluate the same Contract 10 `CapabilityCanonicalizer` profile as Policy/Gate/Broker:

- Path invariants apply to `path_strict`/`url_strict` resource and path/cwd fields; noncanonical paths/URLs are rejected rather than silently repaired.
- `opaque_text` fields are not path-normalized but remain subject to known-secret, secret-marker, taint, and egress scanning; no secret/exfiltration guarantee is weakened.
- Protected resource inventory must derive from actual configured controller/policy/journal/state/evidence/broker/audit/secret/approved-code resources, including SQLite WAL/SHM/journal sidecars and lock files. Unsafe overlap with a writable workspace fails startup; adapters also reject protected paths as defense in depth.
- Inventory classes are operation-specific: controller/audit/secret resources deny read/write/commit/execute; immutable `/assets` executable/dependency/config assets deny read/write/commit/cleanup and may be executed only by exact approved `proc.spawn`; writable `/workspace` is disjoint from all protected/immutable roots; unsafe overlap fails startup. Filesystem race protection assumes the Contract 10 trusted-ancestry deployment prerequisite; no claim is made against a trusted/OS actor reparenting the workspace.
- Existing floor invariants, unoverridable violations, and `policy/floor.json` remain unchanged. No model input may supply or narrow the inventory.
