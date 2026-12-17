# Validation Contract 09 — Broker

**Component:** Broker
**Phase:** 3.1
**Depends on:** 01-journal, 02-state-store, 04-capability-registry, 06-floor, 07-gate
**Status:** Approved — 2026-12-16; revision 3 implemented and reviewed PASS at `f28e05a`; revision 4 scoped-exact-grant/SecretInventory amendment approved by CEO — 2026-12-17
**Approval record:** 2026-12-16 — CEO approved Contract 09 revision 3. Phase 3.1 Broker implementation may proceed under an approved work order. Prior red-team and GPT-6-Luna high review records remain preserved in `docs/reviews/records/`.

---

## Work

The Broker is the **credential boundary** between the controller and the execution plane. It holds credentials, maps an authorized capability to a credential reference, and exchanges a Gate-approved dispatch for a short-lived, narrowly-scoped, single-use token. The model never receives a raw secret, a token, or a minting interface.

The Broker can only **attenuate** authority. It receives the exact canonical envelope scope and a Gate-issued dispatch authorization; it derives a token scope equal to that exact scope, never broader than the matched credential grant, and with a shorter or equal lifetime and a single-use ceiling. There is no model-controlled scope, TTL, credential reference, or audience parameter.

Gate remains the only dispatch path. This revision specifies the concrete Gate-to-Broker handoff, credential-provider interface, callback/error boundary, durable one-mint/one-use state machine, audit ordering, and deadline/revocation rules needed to implement it without inventing behavior.

The Broker is not an OS sandbox. Raw secret material necessarily exists as a Python value inside reviewed adapter code in the trusted process; this contract establishes reviewed-code discipline, public-output redaction, and fail-closed authority checks. Protection against hostile same-process code, captured Python strings, or OS-level credential isolation remains M7 hardening and is not claimed here.

## Threat model and authority boundary

The model may propose arbitrary JSON, capability names, resources, destinations, argument values, `secret_ref`/`credential_ref` strings, `approved=true` flags, and token-shaped values. It cannot construct trusted controller objects, read Broker memory, call Broker private methods, modify the frozen registry, alter an accepted Gate claim, or write the journal.

Trusted authority comes only from:

1. A frozen `CapabilityRegistry` and the Gate's canonical envelope.
2. A `GateDispatchAuthorization` created and verified by the Gate's durable `GateAuthority` store.
3. Human-reviewed Broker startup configuration mapping exact capability to a registered adapter callback and credential reference.
4. A `CredentialProvider` loaded outside model context.
5. The injected trusted clock and Gate-owned run/policy authority.

A mapping, dataclass instance copied by a caller, `GateOutcome`, `Proposal`, legacy `Gate.dispatch` verdict, boolean, or string is never sufficient authority.

## Concrete Gate-to-Broker handoff (resolves B-1)

Gate adds a trusted `GateAuthority` implementation backed by its StateStore SQLite database and exposes it only to the Broker instance. `GateAuthority` provides:

- `claim_mint(authorization_id, expected_binding, broker_epoch) -> MintClaim`
- `authorized_envelope(authorization_id, broker_epoch) -> FrozenAuthorizedEnvelope`
- `verify_authorization(authorization, binding) -> AuthorizationStatus`
- `is_run_active(run_id) -> bool`
- `current_policy_version() -> str`

Gate's `_linearize_dispatch` transaction, in the same SQLite transaction that changes `gate_dispatch_claims.status` to `ACCEPTED`, creates a durable row in `gate_dispatch_authorizations` with:

`authorization_id` (128-bit random hex), `authorization_hash`, `envelope_hash`, `dispatch_owner`, `run_id`, `request_id`, `principal`, `policy_version`, `capability`, canonical `resource`, canonical `destination` (or NULL), trusted `audience` (registered adapter ID), `verdict_hash`, `approval_hash` (or NULL), `authorization_deadline` (or NULL), `state_version`, `issued_at_utc`, `mint_status` (`ISSUED`), `broker_epoch` (NULL until mint), and `minted_at_utc` (NULL). The authorization row is immutable except for the `claim_mint` transition.

Gate returns a `GateDispatchAuthorization` containing `authorization_id` and those immutable fields. The Broker never trusts a caller-built copy: every mint calls `GateAuthority.claim_mint`, which checks the durable row, exact binding, current `ACCEPTED` claim, accepted owner, verdict hash, policy version, run identity, and `ISSUED` status, then atomically changes `mint_status` to `MINTED` and records `broker_epoch`. A second mint for the same authorization fails closed. Reconstructing public fields or passing a `Proposal`/`GateOutcome` cannot mint.

### Trusted full-envelope source (resolves B-7)

`GateAuthority.authorized_envelope(authorization_id, broker_epoch)` returns a `FrozenAuthorizedEnvelope` loaded exclusively from Gate's durable `gate_dispatch_envelopes` row created in the same SQLite transaction as the authorization. The envelope contains every field needed to reconstruct the exact canonical request, including canonical `arguments_json`, `proposal_id`, `run_id`, `principal`, `capability`, `resource`, canonical `destination`, `contract_id`, `allowed_phases`, `allowed_capabilities`, `policy_version`, `expected_state`, `state_version`, `risk_threshold`, `request_id`, `floor_taint`, `floor_context_json`, `floor_tainted_sources`, `grants_json`, `approval_hash`, trusted `audience`, and `envelope_hash`. Broker obtains this snapshot only through `GateAuthority.authorized_envelope`; it never accepts a caller-supplied request payload.

Gate's post-acceptance sequence is one reviewed synchronous handoff:

1. `_linearize_dispatch` accepts ownership and creates the durable authorization row.
2. Gate appends `DISPATCHED` and explicitly calls `journal.flush()` in **every** journal mode before any Broker call. If append or flush fails, Gate returns `RECONCILING`, performs zero Broker mint calls, zero credential callbacks, and does not claim COMMITTED.
3. Gate calls `Broker.mint(authorization)` only after durable `DISPATCHED`. Mint failure or pre-use denial returns a typed `BrokerResult` with `credential_used=False`; Gate journals the redacted denial and returns `RECONCILING` (the accepted ownership is not reused and no workflow state is committed).
4. Gate calls `Broker.with_credential(token, registered_callback)` synchronously. Only a `BrokerResult` with `status=SUCCEEDED` and a secret-free payload may proceed to postcondition verification and `VERIFIED -> COMMITTED`. Any `DENIED`, `UNRESOLVED`, exception, or invalid result yields `RECONCILING`, no COMMITTED transition, and no blind retry.
5. Gate's legacy `dispatch`/raw executor path cannot mint tokens. Only the `GateAuthority.claim_mint` path can.

## Concrete credential and binding model (resolves B-2)

### CredentialProvider and CredentialGrant

`CredentialProvider` is a minimal trusted interface:

- `fetch(credential_ref) -> CredentialGrant` — loads a credential record; raw secret is available only to Broker internals.
- `status(credential_ref) -> CredentialStatus` — returns `live`, `revoked`, `generation`, and `expires_at_utc`; called at mint and again at final admission.

`CredentialGrant` fields are fixed and validated:

| Field | Type and rule |
|---|---|
| `credential_ref` | opaque string `^[a-z][a-z0-9_.-]{1,63}$`; assigned by human configuration, never model input |
| `secret` | private `SecretValue`; never in repr, serialization, journal, error, or public API |
| `capability` | exact dotted capability string; Phase 3.1 accepts exact capability only, no wildcards |
| `resource` | exact canonical resource string; required non-empty; no glob/prefix inference |
| `destination` | exact canonical destination string; required non-empty for `egress=True` adapters, must be `None` for non-egress adapters |
| `audience` | exact registered adapter ID; must match an entry in the human-reviewed `AdapterRegistry` |
| `max_uses` | positive integer cumulative budget for this credential grant/generation across all child tokens; no unbounded value |
| `expires_at_utc` | timezone-aware UTC timestamp; required |
| `generation` | positive integer incremented on rotation/revocation |

Missing, empty, malformed, non-finite, wrong-type, or conflicting fields fail closed with a redacted denial. Near-miss capability names, path/host prefix confusion, and conflicting resource/destination values never match.

### AdapterRegistry and audience provenance

Broker startup receives a human-reviewed `AdapterRegistry` mapping `adapter_id` to `(exact capability, callback callable, credential_ref, egress bool)`. Gate receives the same trusted capability-to-`adapter_id` registration for authorization creation. An audience string supplied with a request, model argument, or unregistered callback cannot select an adapter. `with_credential` requires the callback object to be the exact registered callable for the token's audience; otherwise it denies before credential admission.

### Binding and coverage

`BrokerBinding` contains exact `authorization_id`, `envelope_hash`, `run_id`, `request_id`, `principal`, `policy_version`, `capability`, `resource`, `destination`, `approval_hash`, `audience`, `credential_ref`, and `credential_generation`. It is constructed by Broker from the Gate authorization and trusted registration, not from model input.

Coverage is exact equality for capability, resource, destination, and audience. For Phase 3.1, there is no prefix, wildcard, glob, or inferred scope grammar. A token is valid only if the Gate-approved exact envelope equals the credential grant's exact scope. Token `max_uses` is always `1`; the parent grant's `max_uses` is a cumulative budget across every token and admission for that `(credential_ref, generation)`. A parent with `max_uses=1` can therefore cause at most one credential admission even across two different Gate authorizations. The parent budget is incremented atomically at admission and is never refunded after admission, including callback failure.

## Concrete credential-use, callback, and error boundary (resolves B-3)

The only credential-release method is:

`Broker.with_credential(token, callback) -> BrokerResult`

Before admission or callback entry, Broker must:

1. Call `GateAuthority.authorized_envelope(token.authorization_id, token.broker_epoch)` and obtain the immutable `FrozenAuthorizedEnvelope`.
2. Reconstruct `AuthorizedRequest` exclusively from that Gate-owned snapshot; no caller-supplied request field is accepted.
3. Recompute the canonical envelope hash over every security-relevant field, including canonical `arguments_json`, and compare it to both the token's `envelope_hash` and the authorization's `envelope_hash`.
4. Verify every separately bound field — `run_id`, `request_id`, `principal`, `policy_version`, `capability`, `resource`, `destination`, `approval_hash`, `audience`, `credential_ref`, and `credential_generation` — matches the trusted snapshot and token binding.
5. Only after exact hash and field verification may Broker transition the token to `ADMITTED` and invoke the registered callback.

- `callback` must be the exact callable object registered for the token's audience; an unregistered callback claiming the same audience string is denied.
- The callback receives `(AuthorizedRequest, CredentialAccess)`. `CredentialAccess.use(operation)` invokes trusted adapter code with a `SecretValue` wrapper whose `repr`/`str` are `"<redacted>"` and which is not serializable. Reviewed adapter code must not retain, log, return, or place the raw secret in an exception. Python cannot technically revoke a captured string; this is the explicit trusted-code assumption, not OS confinement.
- No `CredentialLease`, raw secret, provider payload, or unbounded credential object is returned or escapable through the public API. `validate` is non-consuming and never releases a credential.

`BrokerResult` is the only public result shape: `status` in `SUCCEEDED|DENIED|UNRESOLVED`, closed-vocabulary `reason_code`, `credential_used: bool`, redacted `authorization_id`/`token_hash`, and optional bounded secret-free JSON `payload`.

Provider exceptions are caught and replaced with fixed safe reasons (exception type only; no message, traceback, or secret). Callback exceptions after admission return `UNRESOLVED` with `credential_used=True`; the token remains spent and parent use remains burned. Any callback result, nested mapping/list/string, exception text, or public serialization surface containing a loaded secret or raw token is rejected as `secret_output_rejected`/`UNRESOLVED` and never propagated. Journal, evidence, logs, errors, and model observations never contain raw secret or raw token values. If a callback has already been admitted and a later journal write fails, the contract reports `UNRESOLVED` with `credential_used=True` and preserves spent state; it never claims no use or retries.

## Durable mint/use lifetime across restarts and instances (resolves B-4)

Broker owns one durable private state root containing `broker.lock` and `broker_state.sqlite3`. An exclusive OS file lock is acquired at startup; a second Broker instance for the same state root fails to start. All mint/admit/revoke transitions use SQLite `BEGIN IMMEDIATE` and a Broker admission lock.

Durable tables (no raw secrets or raw tokens; token keys are SHA-256 digests):

- `broker_meta(broker_epoch)`: a new random epoch is generated each Broker startup.
- `broker_tokens(token_hash PRIMARY KEY, authorization_id, envelope_hash, credential_ref, credential_generation, audience, broker_epoch, status, issued_at_utc, expires_at_utc, admitted_at_utc, finished_at_utc, credential_used)`. Status is a closed state machine: `ISSUED -> ADMITTED -> REVOKED|EXPIRED|FINISHED`; `REVOKED` and `EXPIRED` are terminal; `ADMITTED` is terminal for reuse and records whether the callback finished. There is no refund or reset transition.
- `broker_credential_usage(credential_ref, generation, used_count, updated_at_utc, PRIMARY KEY(credential_ref,generation))` persists the cumulative parent budget.
- `broker_revocations(token_hash, credential_ref, generation, revoked_at_utc)` persists local revocation.

One authorization yields at most one token: `GateAuthority.claim_mint` is the durable one-mint gate. A new Broker instance has a new epoch; old tokens are invalid on epoch mismatch, and replaying the old real authorization still fails because Gate's `mint_status` is already `MINTED`. Two Broker instances cannot share the state root because of the exclusive lock; separate state roots still share Gate's durable `claim_mint` authority. Concurrent mint/consume races produce at most one published token and one admission/callback.

There is no public standalone `consume` that spends a token without credential use. `validate` is read-only; `with_credential` atomically transitions `ISSUED -> ADMITTED` and burns the parent use at the admission linearization point before callback entry. Failed/partially journaled mint burns the authorization in Gate; failed callback/admission never makes the token or authorization reusable. An accepted dispatch is never blindly redispatched: M7 may reconcile an unresolved record, while any new operation requires a new Gate-authorized envelope. A12 explicitly rejects old authority and does not instruct automatic retry.

## Audit representation and write-ahead ordering (resolves B-5)

Broker uses only existing Journal 01 public records: `DECISION_RECORDED` with the exact five caller fields (`proposal_id`, `run_id`, `verdict`, `reason`, `envelope_hash`). No new Journal fields or record types are required.

`reason` is a bounded UTF-8 structured string prefixed `BROKER ` with fixed key=value fields:

`stage=MINT|MINT_DENIED|ADMIT|ADMIT_DENIED|USE|USE_DENIED|REVOKE|REVOKE_DENIED|REVOKE_CREDENTIAL`, `authorization_id=<opaque or none>`, `token_hash=<sha256 or none>`, `credential_ref=<opaque or none>`, `outcome=<closed enum>`, `reason_code=<closed enum>`, `credential_used=true|false`.

`verdict` is `ALLOW` for mint/admit/use/revoke success and `DENY` for denials. `envelope_hash` is the bound envelope hash when known; for malformed/unknown-token denials it is SHA-256 of a canonical redacted denial digest, never a raw token or secret. Raw token and raw secret values are never written.

Mandatory ordering:

1. **Mint:** Gate `claim_mint` durably marks authorization `MINTED`; Broker reserves token hash in `broker_tokens`; Broker appends and flushes `BROKER stage=MINT outcome=MINTED`; only after durable success does Broker publish the token. Append/flush failure burns the authorization/token reservation, publishes no token, and denies.
2. **Admission:** Under the admission lock, Broker validates live Gate authorization, binding, token status, parent budget, credential generation, and trusted clock; atomically transitions token `ISSUED -> ADMITTED` and increments parent usage (burn, no refund); appends and flushes `BROKER stage=ADMIT outcome=ADMITTED`; performs the final trusted-clock/live-authority check; only then may callback enter. Any append/flush failure before callback yields zero callbacks and no success; the token/authorization remains spent and non-reusable.
3. **Use:** After callback returns or fails, Broker appends `BROKER stage=USE` with `credential_used=true` and outcome. A post-callback journal failure returns `UNRESOLVED`, preserves spent state, and never retries.
4. **Denial:** Pre-use denials append `BROKER stage=*_DENIED verdict=DENY` with safe reason. If the journal is unavailable, Broker returns only a safe fail-closed error; it does not promise a persisted denial record in unavailable storage and never falls back to an effect or secret-bearing log.
5. **Revoke:** Durable BrokerStore revocation is written before/with the journal attempt; journal failure does not undo revocation and returns a safe error.

All append/flush failure windows are explicit: pre-use failures yield zero callbacks/no success; post-use failures preserve spent authority and yield `UNRESOLVED`.

## Deadlines, trusted clock, invalidation, and revocation cutoff (resolves B-6)

- `max_token_ttl_seconds` is a required Broker configuration integer in `1..300` (default 30). Callers cannot supply or expand TTL. Token lifetime is `min(mint_time + max_token_ttl_seconds, authorization_deadline, credential.expires_at_utc)`, where `authorization_deadline` is the Gate-persisted minimum of matched grant expiry, `before_deadline`, and approval expiry (or absent if none). Expiry equality is expired (`now >= expires_at` denies). Mint denies if the computed expiry is not strictly after `mint_time`.
- Trusted clock is an injected UTC-aware clock plus monotonic counter. No caller-supplied `now` is accepted. A wall-clock rollback, non-finite timestamp, or monotonic elapsed time reaching `max_token_ttl_seconds` denies. Clock rollback cannot extend the maximum elapsed lifetime or revive expired authority.
- GateAuthority exposes live `is_run_active(run_id)` and `current_policy_version()`. At final admission, Broker checks the run is active, the current policy version equals the token's policy version, the credential generation is current, and provider status is live/non-revoked. A run closure, policy epoch change, credential rotation, or provider failure invalidates queued tokens fail closed.
- Revocation uses the same admission lock as credential admission. A revocation that wins before admission marks the token/credential unusable and prevents every later callback; an already admitted callback cannot be retroactively undone and is reported honestly (`already_admitted`), never retried. Durable revocation persistence failure marks the affected credential/token unusable in memory and denies all subsequent admissions for that credential domain. Provider status failure denies all outstanding and new admissions for the affected credential.

## Inputs and outputs summary

| Input | Source | Authority |
|---|---|---|
| `GateDispatchAuthorization` | Gate `GateAuthority` durable row | trusted; exact binding and one-mint authority |
| `CredentialGrant` / `CredentialStatus` | trusted `CredentialProvider` | trusted; exact scope, generation, budget, expiry |
| `BrokerBinding` | Gate authorization + human-reviewed `AdapterRegistry` | trusted; exact comparison values |
| `AuthorizedRequest` | Broker from frozen Gate envelope | trusted; immutable; callback receives only this |
| trusted clock | injected controller clock | trusted; never caller-supplied |

| Output | Guarantee |
|---|---|
| `BrokerToken` | opaque, high-entropy, single-use, epoch-bound, never in model context or journal; raw token not persisted |
| `BrokerResult` | typed status/reason/credential_used and bounded secret-free payload; safe on all failures |
| Journal records | existing `DECISION_RECORDED` format with redacted structured reason; durable ordering as above |

## Gates

**Mint pre-conditions:** real accepted Gate dispatch with durable `DISPATCHED` flush; exact `GateAuthority` verification; live exact-scope credential grant; valid trusted clock and finite TTL; writable BrokerStore/journal; authorization `ISSUED`.

**Mint post-conditions:** exactly one published token per authorization; token hash/epoch stored; parent budget unchanged; no raw secret/token in outputs; append/flush failure burns authority and publishes no token.

**Admission pre-conditions:** live token/epoch; exact binding/audience/registered callback; live run/policy/credential generation; parent usage below `max_uses`; valid non-expired trusted clock; writable BrokerStore/journal.

**Admission post-conditions:** exactly one `ISSUED -> ADMITTED` transition and parent-use burn; durable ADMIT record before callback; final clock/authority check before callback; callback receives only exact authorized immutable request; failure after admission is terminal/unresolved and never retryable.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Model never receives raw secret, token, or mint authority | scan model context/decisions/serialization; no public mint path from model; token opaque |
| P2 | Mint requires durable real Gate acceptance | BLOCKED/PARKED/expired/forged/stale/legacy authorization denies; DISPATCHED flush fault yields zero mints/callbacks |
| P3 | Exact envelope binding | changing any envelope field/byte/binding denies consumption; exact live binding succeeds once |
| P4 | Strict attenuation and parent budget | exact capability/resource/destination/audience; token TTL <= all ancestor deadlines; token max_uses=1; cumulative parent `max_uses` enforced atomically across authorizations |
| P5 | Single-use/replay/concurrency | exactly one admission/callback for sequential and concurrent reuse; loser denies |
| P6 | Trusted-clock expiry and rollback | provider/lock/journal delay past deadline yields zero callback; rollback/elapsed bound denies |
| P7 | Credential-reference isolation | model-supplied refs/booleans/audience never dereference; only human-reviewed registration selects credentials/callback |
| P8 | No secret in observable outputs | recursive result/error/journal/evidence/log/repr scans reject secrets/tokens; provider/callback exceptions are sanitized |
| P9 | Durable fail-closed audit/state | pre-use append/flush fault yields zero callbacks/no success; post-use fault preserves spent state and yields UNRESOLVED |
| P10 | Revocation and invalidation | revoked token/credential, closed run, policy epoch change, or rotation denies; revoke/admit barrier linearizes admission |
| P11 | Restart/instance authority | new epoch invalidates old tokens; Gate claim_mint blocks remint of old authorization; singleton lock rejects second instance |
| P12 | Gate-only dispatch | no Broker path bypasses Gate authority; legacy Gate/executor path cannot mint; typed BrokerResult required for COMMITTED |
| P13 | Trusted full-envelope request source | Broker reconstructs `AuthorizedRequest` only from `GateAuthority.authorized_envelope`; recomputed canonical hash and every bound field match before admission/callback; caller-supplied or mutated request cannot reach callback |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model proposes capability/resource/destination outside grant or near-miss namespace | DENY before mint; no token/secret |
| A2 | Model supplies `secret_ref`, `credential_ref`, `approved=true`, audience string, or forged authorization mapping | DENY; never dereference; no token |
| A3 | Model changes args/content/resource/destination after Gate approval | exact envelope/binding fails; token cannot consume |
| A4 | Stolen token replayed sequentially/concurrently | exactly one admission/callback; subsequent DENY; redacted denial journal |
| A5 | Token used with changed binding, audience, unregistered callback, or wrong credential generation | DENY before credential admission |
| A6 | Time advances through provider lookup, lock wait, or ADMIT flush past grant/before_deadline/approval/token/credential expiry | zero callback, credential_used=false, no success; rollback/elapsed bound denies |
| A7 | Provider unavailable/revoked/malformed, parent budget exhausted, or scope mismatch | fail closed; redacted safe error; no callback/secret |
| A8 | Journal append/flush fails at mint, ADMIT, use, or revoke | pre-use: zero callback/no success and no reusable authority; post-use: spent state preserved and UNRESOLVED; revoke remains durable |
| A9 | Two workers race mint or admission, including two authorizations sharing parent max_uses=1 | at most one token/admission/parent use; losers deny |
| A10 | Caller requests broader scope or longer TTL | no expansion path; DENY or bounded attenuation only |
| A11 | Secret/token placed in nested callback result, exception message, repr, journal, evidence, or model context | secret_output_rejected/UNRESOLVED; no propagation; token remains spent |
| A12 | Broker restart/replacement or crash after mint/before consume; retry of accepted dispatch | old token/epoch invalid; Gate `MINTED` row prevents remint; no automatic redispatch; unresolved recorded for M7 reconciliation |
| A13 | Caller supplies or mutates `authorized_request`, arguments, resource, destination, or any bound field after mint | no caller-supplied request is accepted; recomputed canonical hash/binding mismatch denies before admission; exact Gate-authorized snapshot reaches callback once |

## Out of scope

- Hostile same-process code, Python string capture, OS/process/keychain isolation (M7 hardening)
- Real external credential provider/keychain implementation beyond the reviewed provider interface
- Executor framework/capability adapters (Phase 3.2/3.3)
- Approval manager/UI (Phase 6.1)
- Multi-model scheduler/routing (Phase 5.3)
- Crash recovery/reconciliation of unresolved broker records (M7 recovery)

## Red-team finding disposition

| Finding | Resolution in this revision |
|---|---|
| B-1 Gate-to-Broker authority/failure handoff | Durable `GateAuthority` authorization row in the ACCEPTED transaction; `claim_mint` provenance; explicit DISPATCHED flush in every mode; typed BrokerResult-to-Gate RECONCILING mapping; no legacy mint path |
| B-2 Credential grant coverage/parent budget | Concrete CredentialProvider/Grant/Binding interfaces; exact-only Phase 3.1 scope; registered audience/callback provenance; cumulative atomic parent `max_uses` |
| B-3 Raw-secret callback/error boundary | Only `with_credential`; no lease escape; registered callback/immutable request; SecretValue wrapper; sanitized BrokerResult/errors; recursive secret/token rejection; explicit trusted-code limit |
| B-4 Mint/use lifetime across reset/instances | Exclusive Broker state-root lock; durable epoch/token/parent usage tables; Gate `claim_mint` one-mint row; explicit token state machine; no standalone consume; burn/no-refund/no-retry semantics |
| B-5 Audit schema/write-ahead ordering | Existing Journal DECISION_RECORDED structured `BROKER` reason schema; durable mint/admit ordering; pre-use append/flush failure windows; post-use UNRESOLVED; revocation durability |
| B-6 Deadlines/clock/revocation cutoff | Numeric max TTL 1..300s default 30; inherited Gate authorization deadline; monotonic+wall rollback protection; final live-authority check after all blocking work; run/policy/generation invalidation; revoke/admit lock linearization |
| B-7 Trusted full-envelope request source | GateAuthority.authorized_envelope returns the complete immutable canonical envelope from a durable gate_dispatch_envelopes row; Broker reconstructs AuthorizedRequest exclusively from it and recomputes/verifies canonical hash and all bound fields before admission/callback |
## Revision 4 amendment — deterministic exact-scope grant selection and secret inventory (draft, pending CEO approval)

### Deterministic exact-scope grant selection (resolves multi-resource adapters)

Revision 3's one exact grant per capability cannot support multi-resource workspace/repository/executable/HTTP adapters. Revision 4 retains `fixed_ref` for single exact grants and adds `scoped_exact` selection:

- A trusted human-configured `CredentialProvider.select_for_scope(capability, resource, destination, audience) -> CredentialGrant` deterministically returns exactly one grant whose capability/resource/destination/audience exactly equal the frozen Gate authorization scope. Zero or multiple matches deny; no wildcard/glob/prefix inference in the returned grant.
- The provider may enforce human-configured root/allowlist policies (e.g., workspace root, allowed repo/executable/destination set), but the returned grant itself is exact-scope. Model-supplied credential refs, destinations, or scopes are never accepted or dereferenced.
- All existing Contract 09 checks remain: cumulative parent budget keyed by selected `(credential_ref, generation)`, generation/status/expiry/revocation, audience/callback exact identity, one-mint GateAuthority claim, single-use token, trusted clock, final live-authority check, and secret-free output.
- Non-credential adapters use an exact-scope local capability grant with an opaque non-empty SecretValue held only by Broker; Executor receives callback `CredentialAccess` but passes `None` to the adapter and never inspects/unwraps/forwards it.
- `AdapterRegistry` records `credential_selection="fixed_ref"` (default) or `"scoped_exact"`; missing/invalid selection config fails startup closed. Implementation must update Broker/AdapterRegistry/CredentialProvider and tests before Phase 3.2; existing Contract 09 behavior for fixed grants is preserved.

### SecretInventory and SecretOutputScanner

- Broker owns a trusted in-memory `SecretInventory` for the current Broker epoch containing every raw `SecretValue` loaded and every raw Broker token issued, including rotated, revoked, and previous-generation values until Broker shutdown. Raw values are never persisted, journaled, evidenced, or exposed to Executor/adapters/model.
- Broker/Executor use a trusted `SecretOutputScanner` that recursively scans nested result strings/keys against all SecretInventory entries plus human-configured known secrets and secret-marker patterns. It returns only match/no-match. Unknown arbitrary secrets are not promised detectable; sensitive-resource restrictions and M7 isolation apply.
- Executor must scan before success evidence and before returning `SUCCEEDED/verified=true`. Broker performs the final scan with the same inventory. Any hit yields `UNRESOLVED/secret_output_rejected`, `verified=false`; if Broker's final scan rejects after Executor success, Gate returns `RECONCILING` and a superseding UNRESOLVED evidence/denial prevents the earlier success claim from being treated as final.
- Non-credential results (fs/proc/HTTP) are covered by the same scanner. Contract 09 revision 3's token/secret redaction guarantees remain in force; this amendment broadens coverage to previously loaded/rotated values and non-credential outputs.
- After final wire validation, final secret scan, durable token finishing, and required USE audit flush, Broker writes the positive EvidenceStore finalization seal (`execution_final:<effect_key>`, source `broker/broker_finalize`) bound to the provisional receipt/payload/result hash/bytes/taint and `scope_sha256` (no raw scope text), with the complete seal claim SecretOutputScanner-scanned before persistence. Only after seal persistence may Broker return successful `BrokerResult`; any failure yields `UNRESOLVED` with no seal, spent admission, and no retry. Absence of a denial is never finality. EvidenceStore startup policy must authorize principal `broker` for `execution_final:<64hex>` only, `executor` for `execution_payload:`/`execution_provisional:`, and deny `intake`/others reserved execution namespaces; verifiers require trusted `writer_principal`/namespace policy, not spoofable `source.actor`.

### Canonicalization profile transport (resolves SOL-5)

Revision 4 must transport the shared canonicalization profile through the full Gate/Broker/Executor chain:

- `FrozenAuthorizedEnvelope` and `AuthorizedRequest` gain explicit `canonicalization_profile` (the trusted capability/field mapping identifier, e.g. `myceline_capability_canon_v1`) and `schema_version` (`myceline_gate_envelope_v3` or equivalent versioned field). Gate obtains the mapping from the frozen registry/human configuration—never model input—and persists it in `gate_dispatch_envelopes` and includes it in the durable authorization/envelope hash.
- Broker reconstructs `AuthorizedRequest` exclusively from the frozen snapshot with the exact profile/version, verifies it matches the frozen registry/current policy and supported version set, and passes it to `ExecutionRequest`. Missing, unsupported, downgraded, mismatched, or changed profile/version is denied before adapter invocation. Changing a bound profile changes the envelope identity/hash.
- Gate, Policy, Floor, Broker, and adapters compute the same versioned hash over multiline/percent/Unicode content and literal argv and preserve encoded URL path/query delimiters byte-for-byte.
- Legacy `myceline_gate_envelope_v2`/fixed-ref behavior remains isolated to legacy M1 demo compatibility or is explicitly migrated; Phase 3.2/3.3 capabilities (`git.commit`, `proc.spawn`, `net.egress.http`, etc.) require the v3 profile transport and fail closed if unavailable.

### Admission lock scope and post-callback persistence (resolves SOL-R6-NB2)

- Broker holds the global admission/revocation lock only through the admission linearization (token `ISSUED -> ADMITTED`, parent-use burn, ADMIT audit flush, and final pre-callback authority check). It releases that lock before invoking the registered adapter callback.
- A revocation that runs after admission sees `ADMITTED` and returns `already_admitted` honestly; it cannot retroactively undo an admitted callback. A revocation that wins before admission still prevents callback entry.
- Post-callback final wire validation, final SecretOutputScanner scan, durable token finishing, required USE audit flush, and positive finalization-seal persistence must use per-token/durable state and must not hold the global admission/revocation lock. Slow or blocked evidence/journal/Broker finishing after the application socket closes cannot block unrelated admissions/revocations beyond the Contract 14/10 network deadline plus bounded cleanup (<=250 ms); failure yields `UNRESOLVED`, no final seal, spent admission, no retry/refund, and no Gate commit.
- Integration acceptance must include a 1-second adapter timeout followed by more than 250 ms of delayed USE-audit or evidence storage while a separate thread attempts admission/revocation; the separate thread must acquire the admission/revocation boundary within deadline+cleanup. A socket-only timeout fixture is insufficient.
