# Validation Contract 10 — Executor Framework

**Component:** Executor framework
**Phase:** 3.2
**Depends on:** 01-journal, 02-state-store, 03-evidence-store, 04-capability-registry, 05-policy-engine, 06-floor-enforcement, 07-gate, 09-broker
**Status:** Approved revision 7 — 2026-12-17; independent GPT-6.1-Sol high red-team PASS at `011db3f`
**Approval record:** 2026-12-17 — CEO approved Contract 10 revision 7 and its named cross-contract amendments; Phase 3.2 implementation may proceed under an approved work order.

---

## Work

The Executor is the **hands** of the execution plane. It sits immediately beneath the Broker and above reviewed capability adapters. It receives only the Gate-authorized, immutable `AuthorizedRequest` and the Broker’s `CredentialAccess` through an exact registered callback, maps the request’s exact capability to a frozen, human-reviewed `AdapterBinding`, invokes that adapter once, and returns a bounded, secret-free `ExecutionResult`.

The Executor has **no discretion**:

- It cannot permit or deny authority; Gate and Policy own permission.
- It cannot mint, inspect, select, or release credentials; Broker owns the credential boundary.
- It cannot choose an alternate adapter, infer a capability, retry, or redispatch.
- It cannot commit workflow state; Gate owns state commit after mandatory brokered-result verification.
- It cannot accept a caller-supplied request, adapter, callback, timeout, credential, effect key, expected hash, receipt, or taint classification.

This contract covers the execution framework and the Broker/Gate integration. Capability-specific behavior is in Contracts 11–14. The Executor is **not** an OS sandbox and does not claim literal exactly-once external effects, hostile same-process isolation, unknown-secret detection, or crash reconciliation; those remain M7 hardening. Python in-process timeout is cooperative; process/network adapters must use enforceable timeout/kill mechanisms in their own contracts.

## Threat model and authority boundary

The model may propose arbitrary JSON, capability names, resource strings, destinations, arguments, `effect_key`-shaped values, callback names, credential references, token-shaped strings, or result-shaped values. It cannot:

- construct or invoke `Executor`, `AdapterBinding`, `ExecutionRequest`, `ExecutionResult`, `CredentialAccess`, or `BrokerToken`;
- reach the Executor except through Gate → Broker → exact registered callback;
- modify the frozen capability registry, adapter binding registry, Gate envelope, Broker token, protected inventory, secret inventory, or evidence store;
- choose an adapter, callback, timeout, output limit, credential, effect key, endpoint policy, or taint classification.

Trusted authority comes only from:

1. a Gate-accepted dispatch and the Gate-owned `AuthorizedRequest` reconstructed by Broker from the frozen envelope;
2. the Broker’s exact registered callback invocation after token admission;
3. a frozen `CapabilityRegistry`, frozen `ExecutorAdapterRegistry`, and trusted startup inventories;
4. the injected trusted clock and `EvidenceStore` write authority for principal `executor`;
5. reviewed adapter code in the trusted process.

`BrokerResult.status=SUCCEEDED` means only that the callback returned a sanitized payload. It is **not** proof that an effect succeeded. Gate must call the mandatory brokered-result verifier and require `ExecutionResult.status=SUCCEEDED`, `verified=true`, matching `effect_key`/`capability`, and a valid execution evidence record before `VERIFIED → COMMITTED`.

## Trusted startup inventories and prerequisites

Phase 3.2 must construct these trusted, immutable startup objects from human configuration. Model input can never supply, narrow, or mutate them.

### ProtectedResourceInventory (resolves B-6)

A canonical inventory of controller, policy, persistence, audit, secret, and immutable approved-code assets with **operation-specific classes** (resolves SOL-1):

- **Controller/audit resources (deny read/write/commit/execute):** policy/floor/baseline files and policy directory; controller source/configuration; Journal segment directory/`journal.lock`/segments; StateStore database plus `-wal`, `-shm`, `-journal` sidecars; EvidenceStore database plus SQLite sidecars; Broker state root/`broker.lock`/`broker_state.sqlite3` plus sidecars; audit/evidence/private-evidence directories; configured log/secret-resource roots.
- **Immutable approved assets (deny read/write/commit/cleanup; execute only through exact approved `proc.spawn`):** approved executable, interpreter, dependency, plugin and configuration assets under a human-configured immutable asset root. These assets are not part of the writable workspace and cannot be returned to the model, modified, committed, or cleaned up by fs/Git adapters.
- **Writable workspace root:** a separate physical root for `fs.read`/`fs.write`/`git.commit`, represented virtually as `/workspace/`. It must be disjoint from all controller/audit/secret/immutable-asset roots; unsafe overlap fails startup closed.
- **Virtual asset root:** `proc.spawn` resources use canonical `/assets/...` under the immutable asset root. Only exact `ApprovedExecutableInventory` entries may be executed; `proc.spawn` may read executable/dependency/config bytes only for identity validation, never return them, and never write/modify/cleanup/commit them.

Adapters receive the inventory read-only and apply operation-specific checks: fs/Git reject any controller/audit/secret/immutable-asset path; `proc.spawn` rejects controller/audit/secret paths and any `/assets` entry not in the exact approved executable inventory. Tests must cover configured ordinary-name database/lock paths, WAL/SHM sidecars, policy/floor/baseline, journal locks, controller code/config, immutable executable/dependency/config assets, and permissive Gate/Floor substitutes.

### Filesystem race threat boundary (resolves SOL-3)

Pinned directory fds identify opened directories; they do **not** freeze directory ancestry against an external process that can rename/reparent an opened ancestor. Phase 3.2/3.3 therefore uses an explicit **reviewed-code trust model**, not uid/gid/ACL isolation (resolves SOL-R4-B1):

- **Trusted writers:** the controller process (Gate, Broker, Executor, reviewed fs/git adapters) and human-approved, content-pinned executables launched by `proc.spawn`. The in-process Executor and reviewed adapters are explicitly trusted writers.
- **Untrusted actors:** the model (a structured-proposal producer with no OS filesystem access) and any non-approved/untrusted process. No untrusted process may have OS write/rename/delete authority over the workspace root, its ancestors, or any descendant parent used for resolution, cwd, temp creation, replacement, cleanup, or Git metadata.
- **Supported deployment:** startup records the controller's actual effective uid/gid/groups and verifies configured roots, trusted-code/executable inventories, and that no untrusted executable or writable mount is configured. Same-identity controller + approved content-pinned child is supported because the child is reviewed code contractually excluded from ancestry mutation; unapproved/mutable executables and untrusted processes with write authority violate the boundary and are rejected by allowlist/pinning/deployment configuration. If the deployment cannot exclude untrusted OS writers, filesystem/Git/proc adapters remain disabled.
- **Not claimed:** Phase 3.3 does not verify uid/gid separation or contain hostile same-process/OS actors; kernel-level enforcement remains M7. Root-anchored no-follow fd operations cover symlink/leaf/root replacement under this reviewed-code trust model; no contract claims pinned fds alone prevent a trusted/OS actor or untrusted writable parent from moving an opened directory outside the workspace. New directories created by trusted adapters remain under trusted-controller ownership/mode/ACL.

### SecretResourceInventory and SecretInventory (resolves B-11)

- **SecretResourceInventory** is the human-configured canonical set of secret-bearing paths/roots (credential files, key vaults, `.private-evidence`, broker/credential storage, configured sensitive directories) that filesystem/Git/process adapters must reject even with permissive policy.
- **SecretInventory** is a trusted, in-memory Broker-owned registry of every raw `SecretValue` loaded during the current Broker epoch and every raw Broker token issued in that epoch. It retains rotated, revoked, and previous-generation values for scanning until Broker shutdown; it never persists raw values and never exposes them to Executor, adapters, model, journal, or evidence.
- **SecretOutputScanner** is a trusted interface available to Executor/Gate verification that scans nested strings/keys for any SecretInventory entry plus human-configured `known_secrets` and secret-marker patterns. It returns only match/no-match and never raw values. Unknown arbitrary secrets are **not** guaranteed detectable; enforceable sensitive-resource restrictions and M7 isolation are the controls for unknown secret material.
- Executor must call SecretOutputScanner before writing success evidence and returning `SUCCEEDED/verified=true`. Broker performs a final scan using the same inventory. A hit produces `UNRESOLVED`/`secret_output_rejected`, `verified=false`; no success evidence may remain usable as final. If Broker's final scan rejects after Executor returned success (for example, an inventory update), Gate must return `RECONCILING` and a superseding UNRESOLVED evidence/denial record must prevent the prior success claim from being treated as final.

### Capability-aware canonicalization prerequisite (resolves B-3)

Phase 3.2 must implement one trusted `CapabilityCanonicalizer` used consistently by Gate, PolicyEngine, FloorEnforcer, Broker envelope hashing, and adapters. It is not a global relaxation of existing path validation. It selects an explicit field profile from the frozen capability metadata/schema:

| Profile | Use | Rule |
|---|---|---|
| `path_strict` | filesystem/git `/workspace/...` resource/path fields; `proc.spawn` `/assets/...` executable resource and `/workspace/...` cwd | must already be canonical NFC UTF-8 under the capability's configured virtual root; no `.`/`..`, backslash, percent-encoding, control characters, or silent repair; reject noncanonical forms |
| `url_strict` | `net.egress.http` resource | RFC 3986 component-preserving canonicalization; preserve escaped path/query semantics; reject userinfo, fragments, dot segments, ambiguous/nested percent encodings, control/whitespace, backslashes, noncanonical host/port; never NFKC/percent-decode delimiters into new path/query structure |
| `opaque_text` | `fs.write.content`, `git.commit.message`, `proc.spawn.argv[]` | preserve exact UTF-8 characters/bytes; no NFKC, percent decoding, path normalization, or control stripping; adapter schema enforces allowed controls and bounds |
| `literal_path` | `git.commit.paths[]` | restrictive literal filename grammar; no `*?[]:`, backslashes, control, `..`, leading dash, protected components; never treated as a pathspec |
| `host_strict` | `net.egress.http.destination` | lowercase ASCII/IDNA host with optional exact port; no userinfo/percent/control; exact equality with URL authority, Gate authorization, allowlist, and Broker grant |

The frozen envelope hash must include the canonicalization profile identifier and schema version (bump from `myceline_gate_envelope_v2` to `myceline_gate_envelope_v3` or equivalent explicit versioned field). Noncanonical resource/path/URL syntax must be rejected, not silently repaired. Opaque text fields remain subject to Floor secret-marker/known-secret/taint scanning and size/schema bounds.

**Required cross-contract amendments before Phase 3.2 implementation:** Contracts 05 (Policy), 06 (Floor), 07 (Gate), and 09 (Broker) must be amended to require the same canonicalizer/profile/version and preserve their existing security guarantees. Contract 09 revision 4 must transport the exact profile mapping identifier and schema version through `FrozenAuthorizedEnvelope` → `AuthorizedRequest` → `ExecutionRequest`, include them in the versioned envelope hash, reject missing/unsupported/mismatched/downgraded profiles before adapter invocation, and isolate or migrate legacy v2/fixed-ref paths. Until those amendments are approved, Phase 3.2 implementation is blocked. No broad opaque-string exemption is permitted for resource fields.

### Deterministic exact-scope Broker grant selection prerequisite (resolves B-4)

Contract 09 revision 3 currently registers one exact credential grant per capability, which cannot support multi-resource workspace, repository, executable, or HTTP destination adapters. Phase 3.2 must implement the approved Contract 09 revision 4 amendment:

- retain `fixed_ref` registration for existing exact single-resource adapters;
- add `scoped_exact` registration where a trusted human-configured `CredentialProvider.select_for_scope(capability, resource, destination, audience) -> CredentialGrant` deterministically returns exactly one grant whose capability/resource/destination/audience equal the frozen Gate scope;
- zero or multiple matching grants deny; returned grants are exact-scope (no wildcard/glob/prefix inference); model-supplied credential refs/scope are never accepted;
- cumulative parent budget, generation, revocation, expiry, status, and audience/callback identity checks remain exactly as Contract 09 requires, keyed by the selected grant's `(credential_ref, generation)`;
- non-credential operations use an exact-scope local capability grant with an opaque non-empty SecretValue held only by Broker; Executor receives callback `CredentialAccess` but passes `None` to the adapter and never inspects/unwraps/forwards it.

### Mandatory Gate brokered-result verification seam (resolves B-5)

The trusted expected hash/capability source is the accepted frozen envelope created in Gate `_linearize_dispatch` (`_FrozenEnvelope` / `FrozenAuthorizedEnvelope`), not a caller value. Phase 3.2 must amend Gate to require a concrete trusted verifier on the brokered path, for example:

```text
verify_brokered_result(envelope: FrozenAuthorizedEnvelope, broker_result: BrokerResult) -> bool
```

The verifier has access to the accepted envelope hash, expected capability, and EvidenceStore (or an equivalent trusted receipt source). It must require:

1. `broker_result` is a `BrokerResult` with `status=SUCCEEDED`;
2. payload is a mapping with `status=SUCCEEDED`, `verified is True`;
3. `payload.effect_key == envelope.envelope_hash`;
4. `payload.capability == envelope.capability`;
5. non-empty `evidence_id` resolving to the provisional execution receipt for `effect_key`, plus positive Broker finalization seal resolved by `final_execution_receipt(effect_key)` (see below), with matching capability/status/verified/result hash;
6. `payload_evidence_id` resolving to the linked payload-lineage record with matching effect key, payload hash, bytes, and `payload_taint`; Gate verifies the payload_taint binding rather than trusting a caller-supplied classification;
7. no caller-supplied expected hash, receipt, seal, taint, or legacy postcondition fallback can satisfy the brokered commit predicate.

Missing/malformed verifier, verifier exception, wrong/missing effect key or capability, invalid status/verified combination, absent/mismatched provisional receipt, payload lineage, or finalization seal yields `RECONCILING` with no state commit. The legacy non-broker Gate demo path may retain its old postcondition only in an explicitly isolated path; the brokered path must fail closed without the verifier.

### Provisional receipt, positive Broker finalization seal, and tainted-payload lineage (resolves SOL-4 / B-3)

EvidenceStore remains append-only and its existing insert/derive/query taint propagation is unchanged. Phase 3.2 uses three linked records and a **positive** finalization protocol—absence of a denial is never finality:

1. **Payload lineage record:** `claim_key="execution_payload:"+effect_key`, `taint=payload_taint` (`untrusted` for fs.read/proc/HTTP content; `trusted` for fs.write/git metadata), claim includes `effect_key`, `capability`, `payload_sha256`, `payload_bytes`, `payload_taint`, `scope_sha256`; source `Provenance(actor="executor", mechanism="adapter:"+adapter_id, occurred_at_utc=UTC)`.
2. **Provisional execution receipt:** `claim_key="execution_provisional:"+effect_key`, `taint="trusted"` (attestation only), claim includes `effect_key`, `scope_sha256`, `capability`, `status`, `reason_code`, `verified`, `payload_taint`, `result_sha256`, `result_bytes`, and `payload_evidence_id` pointing to record 1. It is provisional and **never final by itself**.
3. **Broker finalization seal:** after callback returns, Broker performs final wire validation, final SecretOutputScanner scan, durable token finishing (`credential_used`/state), and required USE audit flush; only then does Broker write `claim_key="execution_final:"+effect_key`, `taint="trusted"`, source `Provenance(actor="broker", mechanism="broker_finalize", occurred_at_utc=UTC)`, claim binding `effect_key`, `scope_sha256`, `capability`, `provisional_evidence_id`, `payload_evidence_id`, `result_sha256`, `result_bytes`, `payload_taint`, `status="SUCCEEDED"`, `verified=true`, and a durable Broker completion/audit reference. Only after this seal is durable may Broker return a successful `BrokerResult`.

**Secret-safe scope metadata (resolves B-1):** receipt/lineage/seal claims never persist raw `authorization_id`, `resource`, or `destination`. They store `scope_sha256 = SHA-256(canonical_json_bytes(scope_projection))` using `myceline_result_hash_v1`, where `scope_projection` is the exact JSON object `{"authorization_id","run_id","principal","policy_version","capability","resource","destination","canonicalization_profile","schema_version","envelope_hash"}` from the trusted Gate/Broker request/envelope. Gate verifier recomputes `scope_sha256` from the accepted envelope and compares; changing any scope field changes the digest without exposing raw text in evidence.

**Full-claim secret scan:** before persisting any payload-lineage, provisional-receipt, or final-seal claim, Executor/Broker scans the complete constructed claim dict (including every metadata field) with SecretOutputScanner (SecretInventory active/previous/rotated values + configured known secrets/markers). A hit yields `UNRESOLVED`/`secret_output_rejected`, `verified=false`, `evidence_id=null`, `payload_evidence_id=null`; no claim containing the hit is persisted, no final seal is written, Gate returns `RECONCILING`, and no automatic retry occurs. Denial/error output must not echo the secret. Ordinary secret-free requests finalize normally under the authenticated writer-principal policy.

Consumers deriving content claims must derive from `payload_evidence_id`; EvidenceStore.derive propagates untrusted taint, so file/process/HTTP content cannot satisfy `require_trusted=True` merely by citing the provisional/final execution receipt. The receipts attest execution facts only.

**Final-receipt resolution:** `final_execution_receipt(effect_key)` requires a positive `execution_final:<effect_key>` Broker seal whose `provisional_evidence_id`/`payload_evidence_id`/`result_sha256`/`result_bytes`/`payload_taint`/status/verified fields match the linked provisional receipt and payload-lineage records. EvidenceStore startup policy authorizes `executor` only for `execution_payload:`/`execution_provisional:` and `broker` only for `execution_final:`, records trusted `writer_principal`, and denies `intake`/others reserved namespaces; verifier requires `writer_principal="broker"` for the seal and `"executor"` for provisional/payload, never trusting spoofable `source.actor`. It never treats absence of a denial as final. If final wire validation, final secret scan, token finishing, USE audit, or seal persistence fails, no seal is written; Gate/consumers return `RECONCILING`/not-final and no retry/refund occurs. After a failed denial/seal insert, storage recovery or a separate consumer still requires the positive seal and refuses finality without volatile caller memory. Original evidence remains immutable.

### Receipt hash and byte-count codec (resolves NB-1)

Executor, Broker finalization seal, and Gate verifier use one versioned codec, `myceline_result_hash_v1`:

```text
canonical_json_bytes(value) =
  (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
              allow_nan=False) + "\n").encode("utf-8")
payload_sha256 = SHA-256(canonical_json_bytes(payload))
payload_bytes  = len(canonical_json_bytes(payload))
result_projection = the complete final wire ExecutionResult dict with
  evidence_id = null and payload_evidence_id = null
  (all other fields, including payload, unchanged)
result_sha256 = SHA-256(canonical_json_bytes(result_projection))
result_bytes  = len(canonical_json_bytes(result_projection))
```

Evidence IDs are excluded from `result_sha256`/`result_bytes` so there is no self-reference or future-ID fixed point; the finalization seal binds the actual evidence IDs separately. `payload_*` covers the payload object only; `result_*` covers the complete wire result projection (including status/reason/verified/effect_key/capability/payload_taint/payload) with both evidence IDs nulled. Newline, sorting, separators, Unicode (`ensure_ascii=False`), and UTF-8 byte counting are exact.

Fixed codec vector:

```json
{"status":"SUCCEEDED","reason_code":"ok","verified":true,"effect_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","capability":"fs.write","payload":{"capability":"fs.write","resource":"/workspace/a.txt","sha256":"0000000000000000000000000000000000000000000000000000000000000000","bytes":3},"payload_taint":"trusted","evidence_id":null,"payload_evidence_id":null}
```

- `payload_bytes=142`, `payload_sha256=c1df46b7d1774e5bdde1d2cf717f7b4f825830f11c68ba2ace054c88f7b046ce`
- `result_bytes=386`, `result_sha256=68f1d8fe7c88dc92b30d68bc24116cb24b8330cc74ff067b33c01103912f6343`

Tampering `payload.bytes` from `3` to `4` changes `result_sha256` to `e469004447ab636df7241636eea833d14ba993158ac890a8bf8ab56e364bd1c0`; verifiers must reject the mismatch.

## Required interfaces

### ExecutionRequest

Immutable, derived only from Broker’s `AuthorizedRequest`:

`proposal_id`, `run_id`, `principal`, `capability`, `resource`, `destination`, `arguments_json`, `envelope_hash`, `effect_key` (exactly `envelope_hash`), `authorization_id`, `policy_version`, `canonicalization_profile`, and `schema_version` (the exact supported version transported from Gate/Broker, e.g. `myceline_gate_envelope_v3`). All string/hex/UTF-8/canonical-JSON rules above apply. Missing, mismatched, or downgraded `canonicalization_profile`/`schema_version` is rejected before adapter invocation; both are covered by the envelope hash.

### AdapterBinding and ExecutorAdapterRegistry

Frozen human-reviewed startup registration with: exact `capability`; unique `adapter_id`; implementation callable/object; `requires_credential` boolean; `egress` boolean matching frozen `CapabilityRegistry`; `enabled` boolean (default false for critical/opt-in); `timeout_seconds` integer `1..300`; `max_result_bytes` integer `512..65536`; `idempotency_mode` in `natural|effect_key_required`; `payload_taint_default` in `trusted|untrusted`; `protected_inventory` and `secret_resource_inventory` references; optional executable/endpoint policy references for Contracts 12–14.

Registry validates every binding against frozen `CapabilityRegistry`, rejects duplicates/mismatches, is immutable after load, and fails startup closed on invalid metadata.

### ExecutionResult (internal immutable and final wire dict)

Final callback return is a **plain JSON-serializable dict** with exactly these fields:

```json
{
  "status": "SUCCEEDED | FAILED | DENIED | UNRESOLVED",
  "reason_code": "lowercase_snake_case_closed_code",
  "verified": true,
  "effect_key": "<64 lowercase hex>",
  "capability": "<exact capability>",
  "payload": {},
  "payload_taint": "trusted | untrusted",
  "evidence_id": null,
  "payload_evidence_id": null
}
```

Rules:

- `verified=true` only when `status=SUCCEEDED` and all postconditions pass; `SUCCEEDED` with `verified=false` is invalid and fails closed.
- `effect_key` must equal request `envelope_hash`; `capability` must equal request capability.
- `payload_taint` is required; default is `untrusted` for file content, process output, and HTTP bodies, and `trusted` only for executor-attested metadata that contains no external text (e.g., write/commit hashes). The execution evidence claim remains trusted attestation of bytes/hashes, while consumers must preserve payload taint and derive from untrusted payloads as untrusted.
- `evidence_id` is the provisional execution receipt id after successful Executor evidence insertion; `payload_evidence_id` is the linked payload-lineage record id. Both are `null` only for (a) pre-invocation denials/failures where no adapter was invoked, (b) post-invocation `status=UNRESOLVED`, `reason_code=evidence_unavailable`, `verified=false` where no records could be finalized, or (c) post-invocation `status=UNRESOLVED`, `reason_code=secret_output_rejected`, `verified=false` where full-claim secret scan prevented persistence. Finality is established only by the positive Broker seal resolved by `final_execution_receipt(effect_key)`, not by `evidence_id` alone or absence of a denial. No other null-evidence shape is legal.
- **Depth convention (resolves SOL-NB-1):** one zero-based depth convention applies to the complete final wire `ExecutionResult` root: root dict is depth 0, each nested dict/list child increments depth by 1, and depth 16 inclusive is accepted while depth 17 is rejected. Broker and Executor use the same root/convention; wrapper fields (`status`, `payload`, `evidence_id`, etc.) count. No result accepted by Executor at depth 16 may be rejected by Broker merely because it counted the wrapper differently.
- Canonical JSON byte size of the **complete final wire result** (including framing, evidence_id, payload_evidence_id, and escaping) must be <= `min(binding.max_result_bytes, 65536)`. `max_result_bytes` minimum is 512 so the mandatory safe error envelope is representable. Finite JSON, string keys only; no `SecretValue`, `CredentialAccess`, `BrokerToken`, raw secret, or raw token. Over-size results become UNRESOLVED `result_too_large` with no large payload; no truncation-as-success.
- Core reason codes: `ok`, `invalid_request`, `capability_unavailable`, `capability_disabled`, `binding_mismatch`, `precondition_failed`, `postcondition_failed`, `adapter_exception`, `timeout`, `output_limit_exceeded`, `result_invalid`, `result_too_large`, `secret_output_rejected`, `evidence_unavailable`, `unresolved`. Adapter contracts define additional closed lowercase snake_case codes.

### Executor callback

`Executor.callback_for(capability) -> Callable[[AuthorizedRequest, CredentialAccess], dict] | None` returns the exact stable callback object identity registered in Broker’s `AdapterRegistry` for that capability. No model-callable execute method or direct adapter endpoint exists.

## Concrete execution sequence

1. **Receive only from Broker.** Validate `AuthorizedRequest` shape, UTF-8 fields, 64-hex `envelope_hash`, canonical JSON object `arguments_json`, exact capability, resource/destination types, policy version, and canonicalization profile. Malformed input -> `DENIED`/`invalid_request` without adapter invocation.
2. **Derive identity.** `effect_key = envelope_hash`; no caller-supplied effect key, request, callback, credential, timeout, or taint accepted.
3. **Resolve exact binding.** Exact frozen binding lookup; missing -> `DENIED`/`capability_unavailable`; disabled -> `DENIED`/`capability_disabled`; metadata mismatch -> `DENIED`/`binding_mismatch`. No fallback.
4. **Prepare invocation.** Build immutable `ExecutionRequest`; pass `None` unless `requires_credential=true`, in which case pass Broker `CredentialAccess` without inspecting/unwrapping/retaining it.
5. **Invoke once.** Invoke reviewed adapter exactly once; no retry/fallback/shell.
6. **Catch and classify.** Adapter exceptions, hangs, malformed results, and output-limit kills -> `UNRESOLVED` with fixed safe reason; raw exception text/tracebacks/secrets/tokens never returned. `FAILED`/`DENIED` with `verified=false` only for deterministic pre-effect failures the adapter contract proves no effect occurred.
7. **Validate and scan result.** Enforce wire shape/status/verified/effect_key/capability/payload_taint, canonical JSON, shared depth/size convention (complete final wire result including evidence_id/payload_evidence_id), and absence of secret/token wrappers. Call trusted SecretOutputScanner before evidence/success; any hit -> `UNRESOLVED`/`secret_output_rejected`, `verified=false`, no success evidence.
8. **Record provisional linked evidence.** After invocation and successful wire-result scan, construct secret-safe claims (scope_sha256, no raw resource/destination/authorization_id), scan the complete claims with SecretOutputScanner, then insert payload-lineage record (`execution_payload:<effect_key>`, taint=payload_taint) and provisional receipt (`execution_provisional:<effect_key>`, taint=trusted, referencing payload_evidence_id). Claim-scan hit -> `UNRESOLVED`/`secret_output_rejected`, ids null, no claim persisted; insertion failure -> `UNRESOLVED`/`evidence_unavailable`, ids null; never claim success. Set `evidence_id`/`payload_evidence_id` only after both records are durable.
9. **Return wire result and Broker finalization.** Recompute final canonical size with both ids included; reject over-size. Broker performs final wire validation, final SecretOutputScanner scan, durable token finishing, required USE audit flush, constructs the secret-safe final-seal claim (scope_sha256 + hashes, no raw scope text), scans the complete claim with SecretOutputScanner, then writes the positive `execution_final:<effect_key>` seal bound to the exact provisional receipt/payload/result. Only after seal persistence may Broker return successful `BrokerResult`; any failure/scan hit yields `UNRESOLVED` and no seal. Gate calls the mandatory verifier and `final_execution_receipt(effect_key)`; commit only on verified success with matching final seal, provisional receipt, payload lineage, and recomputed scope_sha256.

## Timeout, output, and secret boundary

- Executor records monotonic start and enforces binding timeout cooperatively around in-process adapters; elapsed timeout -> `UNRESOLVED`/`timeout`, `verified=false`.
- Process and network adapters must implement an enforceable absolute deadline/kill/close in their own contracts; no abandoned thread/worker may send a late request. M7 OS sandbox remains out of scope.
- Output limits apply to the complete final wire result after framing/evidence_id; adapter content budgets must account for JSON escaping. Over-size fails as UNRESOLVED `result_too_large` with no large payload.
- SecretInventory/SecretOutputScanner rules above apply to every result, including non-credential fs/proc/HTTP results and previously loaded/rotated credentials. Unknown secret material is not promised detectable; sensitive resource inventory and M7 controls apply.
- **Admission-lock release bound (resolves SOL-R6-NB2):** Broker releases the global admission/revocation lock before invoking the adapter callback. Post-callback final wire validation, secret scan, Broker finishing, USE audit, and final-seal persistence use per-token/durable state and must not hold that global lock; slow/blocked persistence after socket close must not block unrelated admissions/revocations beyond the network deadline plus <=250 ms cleanup. Required integration fixture: 1-second adapter timeout followed by >250 ms USE-audit/evidence-storage delay observed by a separate admission/revocation thread; it must acquire the boundary within deadline+cleanup, while spent admission, no late request, no retry, no final seal/Gate commit on failure are preserved. A socket-only timeout test is insufficient.
- No raw secret/token in journal, evidence, errors, logs, repr, serialization, model context, or final wire result.

## Idempotency, ambiguity, evidence, and audit

- `effect_key` is exact `envelope_hash`; `natural` read-only adapters and `effect_key_required` mutating adapters follow their contracts. Executor invokes at most once; no retry; M7 owns recovery of UNRESOLVED.
- After adapter invocation, Executor writes the payload-lineage record and provisional receipt; Broker writes the positive finalization seal only after all final checks/finishing/audit succeed. All three claims use secret-safe scope_sha256 digests (no raw scope text) and are SecretOutputScanner-scanned in full before persistence. Consumers derive content claims from `payload_evidence_id`; receipts attest execution facts only.
- Evidence failure after invocation is `UNRESOLVED`/`evidence_unavailable` with `evidence_id=null`, `payload_evidence_id=null`, no success, no retry; no positive seal exists, so no reader can treat a provisional receipt as final.
- Executor does not write Gate lifecycle or Broker token records. Gate owns lifecycle; Broker owns credential/token audit.

## Gate and Broker integration rules

1. Broker `AdapterRegistry` uses `executor.callback_for(capability)` exact identity for the matching adapter id/capability.
2. Gate brokered path uses the mandatory verifier above with the accepted frozen envelope hash/capability and EvidenceStore receipt; `BrokerResult.SUCCEEDED` alone never commits. Missing verifier/evidence/invalid result -> `RECONCILING`.
3. Contract 09 revision 4 scoped exact grant selection is required for multi-resource adapters; non-credential bindings use local exact-scope capability grants and never forward CredentialAccess to adapters.
4. ProtectedResourceInventory, SecretResourceInventory, SecretInventory/SecretOutputScanner, and CapabilityCanonicalizer are startup-required trusted objects; unsafe overlap/missing scanner/canonicalizer fails startup closed.
5. Legacy M1 `FilesystemExecutor` and legacy Gate `dispatch` path are not Phase 3.2 Executor implementations and cannot mint/bypass Broker/Executor authority.
6. No model path or direct adapter execution endpoint exists; tests must prove direct adapter calls cannot reach authority.

## Gates

**Pre-conditions:** exact registered callback; valid immutable request/effect key; exact enabled binding; valid canonicalization profile; trusted inventories/canonicalizer/scanner available; evidence store available; timeout/output bounds valid.

**Post-conditions:** at most one adapter invocation; result wire shape/status/verified/effect_key/capability/payload_taint valid; complete final wire result bounded; secret scan passed before evidence/success; execution evidence written after invocation or legal `evidence_unavailable` shape; Gate mandatory verifier passes before commit.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Exact callback identity/no bypass | Broker accepts only exact `executor.callback_for`; unknown/direct callback denied; no model execute route |
| P2 | Frozen exact binding/no fallback | missing/duplicate/disabled/mismatched binding denies before adapter invocation |
| P3 | Immutable request/effect identity | request derived only from Gate snapshot; `effect_key==envelope_hash`; caller overrides denied |
| P4 | Result shape/verified/taint | wire shape exact; `SUCCEEDED` requires `verified=true`; payload_taint required; invalid/contradictory results UNRESOLVED |
| P5 | Canonicalization profile consistency | Gate/Policy/Floor/Broker/adapter agree on profile/version; multiline message/literal argv preserved; encoded URL delimiters preserved; unsafe paths rejected not repaired |
| P6 | Scoped exact grant selection | multiple exact workspace/HTTP scopes admitted via Contract 09 rev4; exact budgets/generations/revocation/audience; model refs denied |
| P7 | Mandatory Gate verifier | accepted envelope hash/capability + evidence required; wrong/missing effect key/capability/evidence/verifier -> RECONCILING |
| P8 | Secret inventory/scanner | all active/previous/rotated secrets/tokens and configured known secrets scanned before evidence/success; non-credential outputs covered; unknown limits documented |
| P9 | Protected/secret inventories | configured controller/persistence/code/secret resources rejected by fs/git/proc even with permissive Gate/Floor; unsafe startup overlap fails |
| P10 | Output/wire bounds | canonical final wire result <= min(binding.max_result_bytes,65536), max_result_bytes>=512; escaping/framing/evidence_id counted; oversize UNRESOLVED no truncation-as-success |
| P11 | Timeout/ambiguity | cooperative in-process timeout; process/network absolute deadlines; exceptions/timeouts/malformed after invocation UNRESOLVED verified=false; no retry |
| P12 | Evidence ordering/nullability/finalization | evidence after invocation; evidence failure -> UNRESOLVED/evidence_unavailable/verified=false/ids null; positive Broker final seal required for finality; no success without seal |
| P13 | Payload taint | fs.read/proc/HTTP payloads default untrusted; execution attestation trusted only as fact of bytes/hashes; derivation preserves taint |
| P14 | Gate commit condition | commit only on verified success + exact effect key/capability + valid evidence; BrokerResult SUCCEEDED alone never commits |
| P15 | Concurrency/isolation | immutable per-call state; concurrent callbacks no cross-request payload/credential/evidence leakage; at most one invocation per callback |
| P16 | Legacy/direct path isolation | M1 executor/direct adapter calls cannot satisfy Phase 3.2 authority; no Broker/Gate bypass |
| P17 | Operation-specific inventories | immutable executable assets are executable only via exact proc.spawn allowlist; fs/git cannot read/modify/commit them; controller/secret resources denied everywhere; disjoint roots enforced at startup |
| P18 | Positive final seal/lineage/writer policy | provisional receipt and payload lineage are linked; finality requires positive Broker execution_final seal with trusted writer_principal/namespace policy; missing/failed seal never final; consumers deriving untrusted content remain untrusted |
| P19 | Receipt codec/schema transport | exact myceline_result_hash_v1 projections/byte counts match fixed vector; missing/mismatched/downgraded canonicalization_profile/schema_version rejected before adapter |
| P20 | Secret-safe receipt metadata | claims carry scope_sha256 digests not raw scope; full claims SecretOutputScanner-scanned before persistence; metadata hit yields legal UNRESOLVED/secret_output_rejected ids-null shape, no seal/commit/retry |
| P21 | Admission-lock release bound | global admission/revocation lock released before callback; slow post-callback persistence does not block unrelated admission/revocation beyond deadline+<=250ms; spent/no late request/no seal/commit on failure |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model supplies request fields, adapter id, callback, timeout, credential ref, effect key, expected hash, or receipt | ignored for authority; Executor/Gate use only trusted snapshot/binding |
| A2 | Adapter returns non-JSON, `SecretValue`, `CredentialAccess`, `BrokerToken`, nested secret, or raw token | rejected `secret_output_rejected`/`result_invalid`/UNRESOLVED; no propagation/success evidence |
| A3 | Adapter raises or returns malformed result after side effect | UNRESOLVED, verified=false, spent admission preserved, no retry |
| A4 | Adapter hangs past configured timeout | cooperative timeout; process/network adapters enforce absolute deadline/kill/close; zero success |
| A5 | Adapter returns escaping-heavy, deeply nested, non-finite, non-string-key, or oversized final wire result | complete final wire accounting rejects UNRESOLVED `result_too_large`/`result_invalid`; no truncation-as-success |
| A6 | EvidenceStore unavailable after adapter invocation or final seal write failure | UNRESOLVED `evidence_unavailable`/no seal, ids null, verified=false, no Gate commit/retry; separate reader cannot treat provisional receipt as final |
| A7 | BrokerResult SUCCEEDED with wrong/missing effect key/capability, verified false, missing evidence, or absent verifier | mandatory Gate verifier returns false; RECONCILING no commit |
| A8 | Replay same authorization/token/callback | Broker rejects before callback; Executor never invokes second effect |
| A9 | Missing/disabled/duplicate/mismatched binding | DENIED before adapter invocation; no fallback |
| A10 | Secret/token in adapter exception/payload, previous/rotated credential, or non-credential fs/proc/HTTP output | SecretInventory/Scanner rejects before evidence/success; no journal/evidence/error leak |
| A11 | Concurrent Executor callbacks for different effects/scopes | isolated per-call state/inventories; no cross-request payload/credential/evidence leakage |
| A12 | Caller invokes legacy FilesystemExecutor/adapter directly | no Phase 3.2 authority; no mint/admit/commit |
| A13 | Model attempts traversal/percent-encoded/confusable/URL-delimiter canonicalization attack | profile rejects noncanonical resource or preserves exact URL component semantics; no silent repair/endpoint change |
| A14 | Model attempts multi-resource grant expansion or supplies credential ref/destination | deterministic exact-scope selection admits only configured exact scope; outside/prefix/glob/ambiguous denies zero callbacks |
| A15 | Adapter modifies/reads configured state/evidence/broker/policy/code path | protected/secret inventory rejects before effect, even with permissive Gate/Floor |
| A16 | Gate verifier omitted or legacy postcondition fallback used in brokered path | fails closed RECONCILING; no commit |
| A17 | Approved executable is also writable/committable or protected root overlaps workspace | startup/precondition fails closed; no contradictory executable enablement path; immutable asset execution only via proc.spawn allowlist |
| A18 | Caller cites provisional receipt; Broker final scan/size/finish/USE audit/seal fails; intake/executor spoofs execution_final source metadata | derivation via payload_evidence_id remains untrusted; no positive broker-principal seal exists so reader refuses finality; reserved namespace writes denied; no commit/trusted promotion/retry |
| A19 | Tamper payload.bytes or wire field; omit/downgrade schema_version/profile | recomputed codec mismatches expected/tamper vector; verifier rejects before commit; version/profile mismatch denied before adapter |
| A20 | Known/previous/rotated secret appears only in request resource/destination/authorization metadata; adapter returns secret-free FAILED payload | raw secret appears in no evidence/journal/error/wire output; metadata claims use digests and scan before persistence; rejection yields UNRESOLVED/secret_output_rejected ids null, no seal/commit/retry |
| A21 | 1s adapter timeout then >250ms delayed USE audit/evidence storage; separate thread attempts admission/revocation | separate thread acquires admission/revocation within deadline+<=250ms; spent authority preserved; no late request/retry; no final seal/Gate commit on finalization failure |

## Out of scope

- OS/process/network sandboxing, hostile same-process isolation, kernel credential confinement (M7)
- Unknown arbitrary-secret detection beyond SecretInventory/configured known secrets/sensitive-resource restrictions
- Real external credential-provider/keychain integration (M4)
- Capability-specific adapter behavior (Contracts 11–14)
- Approval UI, presets, observe mode (Phase 6.1)
- Orchestrator/model invocation/scheduler/budget manager (Phase 4–5)
- Crash recovery/reconciliation of UNRESOLVED effects (M7)
- Literal exactly-once external side effects (Contract 07 limitation remains)

## Controlled test substitutes

Phase 3.2 tests use controlled adapters, temp workspaces, temporary SQLite stores, controlled clocks, fake credential providers/callbacks, and local mock HTTP/process substitutes. No real external network, production secrets, production keychains, or production repositories. Passing component tests does not claim M4 real-provider or M7 OS isolation.
