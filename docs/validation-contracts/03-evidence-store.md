# Validation Contract 03 — Evidence Store

**Component:** Evidence Store
**Phase:** 1.3
**Depends on:** 01-journal
**Status:** Approved — 2026-12-15; Phase 3.2 payload-lineage/final-receipt clarification approved by CEO — 2026-12-17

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

## Phase 3.2 amendment — execution receipt / payload lineage and finality (draft, pending CEO approval)

No insert/derive/query API change is required; the existing `taint` propagation is the enforcement mechanism:

- Executor writes a payload-lineage record (`claim_key="execution_payload:"+effect_key`, `taint=payload_taint`) and a trusted **provisional execution receipt** (`claim_key="execution_provisional:"+effect_key`, `taint="trusted"`, `payload_evidence_id` referencing the lineage record). Neither is final by itself. Claims carry digest-only `scope_sha256` instead of raw resource/destination/authorization_id and are fully SecretOutputScanner-scanned before persistence; a scan hit yields no evidence record, ids null, UNRESOLVED/secret_output_rejected.
- Consumers deriving content claims must derive from `payload_evidence_id`; `derive` propagates untrusted taint, so file/process/HTTP content cannot satisfy `require_trusted=True` merely by citing an execution receipt. Receipts attest execution facts only.
- Finality requires a positive durable **Broker finalization seal** (`claim_key="execution_final:"+effect_key`, `taint="trusted"`, source `broker/broker_finalize`) written only after final wire validation, final secret scan, durable Broker finishing, and required USE audit. The seal binds `provisional_evidence_id`, `payload_evidence_id`, `result_sha256`, `result_bytes`, `payload_taint`, status/verified, and a durable Broker completion reference. Absence of a denial is never finality; no seal means not final for every reader, including after storage recovery or a failed seal/denial write.
- Receipt/seal verifiers must check the exact provisional/payload/result bindings using Contract 10 `myceline_result_hash_v1` canonical projections/byte counts; caller-supplied taint classifications are not trusted. Original evidence remains immutable and append-only.

### Startup authorization policy and trusted writer principal (resolves SOL-R4-NB1)

EvidenceStore records an immutable `writer_principal` value copied from the authenticated `principal` argument after `authorize_write` succeeds (never from `claim` or `source` metadata); the insert signature is unchanged. Phase 3.2 startup configures `authorize_write` as follows:

- `executor` may write only `execution_payload:<64hex>` and `execution_provisional:<64hex>`;
- `broker` may write only `execution_final:<64hex>`;
- `intake` may write ordinary evidence keys excluding all three reserved `execution_*` namespaces; ordinary intake behavior outside reserved namespaces is preserved;
- all other principals are denied the reserved execution namespaces.

Final-seal verification requires the `execution_final:<effect_key>` record to have `writer_principal="broker"`; provisional/payload records require `writer_principal="executor"`. `source.actor`/`source.mechanism` are untrusted data and never sufficient authority. Integration tests must grant the real Broker seal-write permission and finalize one matching receipt after token finishing and USE audit flush; intake/executor attempts to create `execution_final` records must be denied even when supplied source metadata claims `broker/broker_finalize`, while normal intake insertion outside reserved namespaces succeeds.
