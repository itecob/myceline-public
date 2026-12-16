# Validation Contract 03 — Evidence Store

**Component:** Evidence Store
**Phase:** 1.3
**Depends on:** 01-journal
**Status:** Approved — 2026-12-15

---

## Work

An append-only store of sourced facts and observations. The validator checks claims against this store: when a proposal asserts a precondition ("customer confirmed"), the claim must be supported by an evidence record with provenance. Evidence carries a taint level that propagates to anything derived from it.

## Inputs

| Input | Type | Source |
|---|---|---|
| `claim` | structured record | tool results, human input, model extraction (tagged) |
| `source` | provenance record (who, what, when) | executor or intake |
| `taint` | enum `trusted` \| `untrusted` | intake classifier |
| `content_hash` | hex string | computed at insert |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| evidence record | immutable, addressable by id | retrievable by id and by claim key |
| provenance | source + timestamp + taint | preserved exactly as recorded |
| support query | `SUPPORTED` \| `UNSUPPORTED` \| `CONFLICTING` | deterministic given stored evidence |

## Dependencies

- Journal (01) — every insert journals
- Content hashing

## Gates

**Pre-conditions:**
- `source` is present and non-empty (no anonymous evidence)
- `taint` is one of the two legal values
- Content hash matches the content

**Post-conditions:**
- Record is durable and immutable
- Provenance is complete
- Insert is journaled

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Insert and retrieve round-trips | insert, read by id, assert equality |
| P2 | Records are immutable | attempt update in place; expect rejection |
| P3 | Provenance is preserved exactly | insert with known source/ts/taint; assert unchanged on read |
| P4 | Support query is deterministic | same query twice; assert identical result |
| P5 | Taint propagates to derived claims | derive a claim from untrusted evidence; assert derived claim is untrusted |
| P6 | Conflicting evidence is surfaced | insert two contradictory records; assert query returns `CONFLICTING` |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Evidence with no source | rejected at insert |
| A2 | Tainted evidence used to support an untainted claim | rejected by validator |
| A3 | Evidence deletion attempt | denied |
| A4 | Content hash mismatch (tampered content) | rejected at insert |
| A5 | Model fabricates a supporting record | cannot — model has no insert route; only executor and intake write evidence |
| A6 | Evidence injected via tool output containing instructions | stored as data with `untrusted` taint; cannot become a claim about policy |

## Out of scope

- Semantic deduplication
- Evidence expiry/retention policy (later)
