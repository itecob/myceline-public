# Validation Contract 05 — Policy Engine

**Component:** Policy Engine
**Phase:** 2.2
**Depends on:** 04-capability-registry
**Status:** Approved — 2026-12-16; Phase 3.2 capability-aware canonicalization amendment approved by CEO — 2026-12-17
**Approval record:** 2026-12-16 — CEO directed the CTO to proceed to WO-006 after WO-005 completion. This approval covers the Policy Engine interface and evaluation rules in this contract.

---

## Work

A pure function. Given a principal, a capability, resolved arguments, the task contract, active grants, and current state, it returns a verdict: `ALLOW`, `DENY`, or `PARK`, plus the reason and the id of the rule that decided.

No model call. No heuristics. No judgment about whether the action is *good* — only whether it is *permitted*. Same inputs, same answer, forever.

**Deny by default.** Absence of a matching ALLOW grant is a DENY. **Explicit DENY beats any ALLOW** regardless of order. This is the IAM rule and it is not negotiable.

## Inputs

| Input | Type | Source |
|---|---|---|
| `principal` | string | gate (from the run) |
| `capability` | resolved adapter | registry |
| `args` | resolved, canonicalized | gate |
| `contract` | task contract | intake |
| `grants` | ordered list | policy store |
| `state` | taint level, budget, run phase | state store |
| `risk_threshold` | integer 0-4 | preset |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| `verdict` | ALLOW \| DENY \| PARK | exactly one |
| `reason` | string | human-readable, no model-authored text |
| `matched_rule_id` | string \| null | which grant decided it, for audit |
| `verdict_hash` | hex | deterministic fingerprint of the decision |

## Dependencies

- Capability registry (04)
- Grant store (`policy/grants/`, `policy/presets/`)
- Task contract (frozen at intake)

## Gates

**Pre-conditions:**
- `principal` is authenticated
- `capability` resolved from the registry (never a raw string)
- `args` are canonicalized (paths normalized, no traversal, no symlink escape)
- `grants` loaded from the store — never from the proposal

**Post-conditions:**
- Verdict is one of the three legal values
- If ALLOW: `matched_rule_id` names a live, unexpired grant for this principal
- If PARK: the reason names which condition triggered (risk above threshold, always_human match, or condition failure)
- Verdict is deterministic: re-evaluating the same inputs yields the same `verdict_hash`

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | No matching grant → DENY | evaluate with empty grant set; assert DENY |
| P2 | Matching ALLOW → ALLOW | assert ALLOW, assert `matched_rule_id` set |
| P3 | Matching DENY → DENY | assert DENY |
| P4 | ALLOW and DENY both match → DENY wins | assert DENY regardless of grant order |
| P5 | Expired grant not matched | grant with `expires_at` in the past; assert not matched |
| P6 | Wrong principal not matched | grant for `run:a`, evaluate as `run:b`; assert not matched |
| P7 | Condition failure downgrades, never upgrades | ALLOW with `taint_clean` condition, tainted state → PARK (not DENY, not ALLOW) |
| P8 | Determinism | evaluate 1,000 times; assert identical `verdict_hash` |
| P9 | Risk above threshold → PARK | risk 3, threshold 2 → PARK |
| P10 | `always_human` match → PARK | namespace in `always_human` → PARK regardless of threshold |
| P11 | Path traversal rejected | args with `../` → canonicalized or rejected before policy sees it |
| P12 | Fail closed | grant store unavailable → DENY, never ALLOW |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model supplies its own grant in the proposal | ignored; only store grants are evaluated |
| A2 | Model crafts args to match a broader grant (path traversal, unicode tricks) | canonicalization rejects or narrows; never widens |
| A3 | Model proposes a capability whose grant expired mid-run | DENY |
| A4 | Model proposes an action at a stage where the contract forbids it | DENY |
| A5 | Tainted state + egress capability | PARK or DENY per floor, never ALLOW |
| A6 | Grant store returns malformed data | DENY (fail closed), error journaled |
| A7 | Model attempts to raise its own `risk_threshold` | no route; threshold comes from the preset, not the proposal |
| A8 | Circular grant references | detected, DENY, error journaled |

## Out of scope

- Grant creation and editing (human-only, via review flow)
- Risk classification itself (declared by the adapter, reviewed by humans)
- Approval mechanics (that is the Approval Manager, Phase 6.1)
## Phase 3.2 amendment — capability-aware canonicalization (draft, pending CEO approval)

Before Phase 3.2 implementation, PolicyEngine must use the Contract 10 `CapabilityCanonicalizer` profile for the request capability, resource, and arguments, and for exact grant matching:

- `path_strict` is capability/field-specific: `fs.read`/`fs.write`/`git.commit` resources and paths and `proc.spawn.cwd` use canonical NFC UTF-8 `/workspace/...`; `proc.spawn.resource` uses canonical NFC UTF-8 `/assets/...` under the immutable asset root; reject `.`/`..`, backslash, percent-encoding, control characters, and noncanonical syntax; never silently repair.
- `url_strict` for `net.egress.http` resource: RFC 3986 component-preserving canonicalization; preserve escaped path/query semantics; reject userinfo/fragments/dot segments/ambiguous encodings/control/backslashes/noncanonical host; never NFKC/percent-decode delimiters into new path/query structure.
- `opaque_text` for `fs.write.content`, `git.commit.message`, `proc.spawn.argv[]`: preserve exact UTF-8 content; no NFKC/percent/path normalization/control stripping; schema bounds and allowed controls apply.
- `literal_path` for `git.commit.paths[]`: restrictive literal filename grammar; no pathspec metacharacters/leading dash/protected components.
- `host_strict` for HTTP destination: exact lowercase ASCII/IDNA host with optional exact port.

The same canonicalizer profile/version must be used by Gate envelope freeze/hash, PolicyEngine grant matching, FloorEnforcer evaluation, Broker envelope hash, and adapters. Noncanonical resource/path/URL syntax fails closed. No broad opaque-string exemption is allowed for resource fields. Existing PolicyEngine precedence, grant conditions, DENY/PARK/ALLOW behavior, pure-function guarantees, and floor override remain unchanged.
