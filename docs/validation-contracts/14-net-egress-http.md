# Validation Contract 14 — HTTP Egress Adapter

**Component:** HTTP egress capability adapter (`net.egress.http`)
**Phase:** 3.3
**Depends on:** 04-capability-registry, 06-floor-enforcement, 07-gate, 09-broker, 10-executor
**Status:** Approved revision 7 — 2026-12-17; independent GPT-6.1-Sol high red-team PASS at `011db3f`
**Approval record:** 2026-12-17 — CEO approved this contract at revision 7; implementation may proceed under an approved work order.

---

## Work

Implement `net.egress.http` beneath the Phase 3.2 Executor. Phase 3.3 is **method-confined HTTP**: `GET` and `HEAD` only, sent to an exact human-allowlisted destination and an exact human-configured `EndpointPolicy`. The adapter authenticates with Broker `CredentialAccess`, returns a bounded UTF-8 response, and never follows redirects, uses proxies/cookies, sends arbitrary model-supplied headers/bodies, or exposes raw credentials.

This adapter is the first brokered non-filesystem capability for the M4 proof path. It is invoked only by the Executor callback after Gate → Broker authorization and receives `CredentialAccess` only because `requires_credential=true`.

## Honest read-only and idempotency boundary (resolves B-10)

HTTP method `GET`/`HEAD` alone does **not** prove that an application endpoint is observational; a GET endpoint can mutate state via path/query, and a credential may carry mutating authority. Therefore:

- The adapter guarantees only: exact destination, exact reviewed endpoint path/query grammar, GET/HEAD method confinement, no request body, no redirects/proxies/cookies, bounded deadline/response, no retry, and broker credential use without exposure.
- Application-level read-only/idempotent semantics are an explicit **reviewed upstream-service and read-only credential-scope assumption**, established by human-configured `EndpointPolicy` plus upstream credential scope—not proven by this adapter. Phase 3.3 tests use controlled read-only mock endpoints. M4 must validate the real upstream credential scope.
- If an endpoint policy or upstream read-only scope is not configured, the binding is disabled. Metadata must not claim verified read-only/natural effect for arbitrary endpoints. `reversibility="read_only_assumed_under_endpoint_policy"` and `idempotency_mode="natural"` apply only to that reviewed policy; no OS/network sandbox claim is introduced.

## Threat model and boundaries

The model may propose arbitrary URLs, hosts, ports, schemes, paths, queries, headers, bodies, redirects, proxy settings, credential refs, or token-shaped strings. It cannot choose a destination outside the exact allowlist, choose a path/query outside `EndpointPolicy`, inject headers/bodies, disable TLS, use proxies/cookies, follow redirects, or select/read a credential.

Trusted authority comes from the Gate/Broker `ExecutionRequest`, frozen binding, trusted startup inventories, and `CredentialAccess`. The adapter must use a reviewed HTTP client with TLS verification, no proxy env, no automatic redirects, no cookies, strict URL/endpoint canonicalization, SSRF address checks, total deadline, response caps, and bounded secret-free output.

**Honest limits:** Not an OS network sandbox or full SSRF-proof browser. DNS pinning, address validation, endpoint policy, and allowlists are reviewed-code controls; kernel-level network isolation remains M7. Real credential-provider/keychain integration remains M4.

## Metadata

| Field | Value |
|---|---|
| capability | `net.egress.http` |
| risk_class | `3` |
| reversibility | `read_only_assumed_under_endpoint_policy` |
| egress | `true` |
| dry_run | `true` (preview destination/method/endpoint; approval preview remains Phase 6.1) |
| resource_pattern | `https://*` (test-only loopback HTTP binding may use `http://127.0.0.1:*` under explicit test config) |
| requires_credential | `true` |
| idempotency_mode | `natural` only under reviewed read-only EndpointPolicy/upstream assumption |
| payload_taint_default | `untrusted` (response body is external data) |
| enabled | `false` by default; exact destination + EndpointPolicy + Broker credential grant required |
| timeout_seconds | configured integer `1..30` (default `10`) |
| max_result_bytes | configured integer `512..65536` (default `65536`) |
| max_response_bytes | configured integer `1..65536` (default `65536`) |
| max_url_bytes | `2048` |
| max_header_count | `100` |
| max_header_bytes | `16384` |

## Resource, URL canonicalization, and EndpointPolicy

### Resource (URL) and canonicalization (resolves B-3)

`resource` uses Contract 10 `url_strict`: canonical absolute URL `scheme://host[:port]/path[?query]`.

- Scheme is `https` in production. `http` is allowed only in explicit loopback test configuration for exact `127.0.0.1`, `[::1]`, or `localhost` destinations and never in production default.
- RFC 3986 component-preserving canonicalization: preserve escaped path/query semantics; never NFKC/percent-decode delimiters into new path segments or query parameters. Reject userinfo (`user:pass@`), fragments, whitespace/control, backslashes, CR/LF/header injection, percent-encoded host tricks, ambiguous/nested encodings, dot segments (`..`) after decoding, and URLs >2,048 UTF-8 bytes.
- Host is lowercase ASCII/IDNA canonical (`host_strict`); destination is `host` or `host:port` (default port omitted: `443` https, `80` loopback http test). The canonical destination must exactly equal `arguments.destination`, configured `allowed_destinations`, Gate authorization destination, Broker grant destination, and EndpointPolicy key. No prefix/glob inference.
- Path/query must match the human-configured `EndpointPolicy` for that exact destination: allowed method (`GET`/`HEAD`), exact path prefix/pattern grammar, closed query parameter key/value policy. Arbitrary path/query values or mutating-action endpoints are rejected before any DNS/request. A mutating GET endpoint on the same allowed host cannot be invoked merely by changing path/query.

### Arguments

```json
{
  "type": "object",
  "properties": {
    "destination": {"type": "string", "minLength": 1, "maxLength": 512},
    "method": {"type": "string", "enum": ["GET", "HEAD"]}
  },
  "required": ["destination"],
  "additionalProperties": false
}
```

`destination` must exactly match URL authority/EndpointPolicy/Broker grant; `method` defaults to GET; only GET/HEAD. No body, model-supplied headers, cookies, auth, proxy, redirect, or timeout fields.

## Credential use and multi-destination grant selection (resolves B-4/B-11)

- `requires_credential=true`; Executor passes Broker `CredentialAccess` only for this binding. Contract 09 revision 4 deterministic exact-scope grant selection (`CredentialProvider.select_for_scope(capability, resource, destination, audience)`) supplies the exact grant for the frozen Gate URL/destination/audience; no model-supplied refs/destinations; budgets/generations/revocation/audience identity preserved.
- Adapter maps exact destination to human-configured auth header/scheme (default `Authorization: Bearer <secret>`); obtains raw secret only inside `CredentialAccess.use`; never logs/journals/returns/copies/serializes it or puts it in URL/query/path/cookie/payload.
- 401/403 -> `FAILED`/`http_status`, verified=false; no secret/token in result.
- SecretOutputScanner (Contract 10 SecretInventory, active and previously loaded/rotated credentials + configured known secrets/markers) scans response payload before evidence/success. Unknown arbitrary secrets are not guaranteed detectable; SecretResourceInventory protects configured secret paths, and M7 confinement remains out of scope.

## Network, SSRF, TLS, and total deadline controls (resolves B-8)

1. **One absolute monotonic deadline** `deadline_monotonic = start_monotonic + timeout_seconds` covers DNS, address validation, connect, TLS handshake, request send, response headers, body reading, and cleanup. Every stage uses `remaining = deadline_monotonic - monotonic()` and fails `timeout` when <=0; per-read timeout resets are forbidden.
2. **Bounded DNS:** resolve exact destination once via a bounded/cancellable strategy (killable worker process or equivalent) with remaining-budget timeout. The resolver worker may issue only bounded DNS queries to the configured resolver (ordinary DNS transport) and, if a local-only resolver is configured, no network traffic; it must not receive `CredentialAccess`/credentials, open the application connection, or issue any application HTTP request. On cancellation/timeout it is terminated and cannot issue a late request. If resolution cannot be bounded/cancelled, fail closed/disable. Validate every resolved address; reject loopback/private/link-local/multicast/unspecified/reserved/metadata unless destination is explicitly configured loopback test. Pin connection to vetted IP; no second resolution/alternate-address reconnect.
3. **TLS:** `create_default_context()` equivalent, certificate and hostname verification enabled, no `CERT_NONE`/unverified context, original Host/SNI preserved, no proxy env (`trust_env=False`/equivalent), no `ProxyHandler`.
4. **Headers/body:** bound header count/bytes (100/16,384); read body at most `max_response_bytes + 1` using remaining deadline; slow-drip peer cannot extend beyond absolute deadline. A watchdog or nonblocking/select loop may close the socket to interrupt blocking reads; no abandoned thread/worker may later send a request or retain a live connection. Cleanup allowance is at most 250 ms after deadline.
5. **Redirects/cookies/retries:** disabled. 3xx returned FAILED/`redirect_not_followed` with no Location fetch/second request; no cookie jar/session; no automatic retry/reconnect/auth retry; HEAD no body.
6. **Response:** only valid UTF-8 text up to cap returned; non-UTF-8/over-cap fails with hash/bytes and no body. No file download, streaming, binary/base64, or response-header dump. Return only status, destination/url, method, content_type, bounded body (2xx), body_sha256, bytes, elapsed_ms. `payload_taint="untrusted"`.

## Postconditions and result

- `SUCCEEDED`/`verified=true` only for one GET/HEAD to exact allowlisted destination/EndpointPolicy, TLS/SSRF checks, no redirect/proxy/cookie/body/header injection, 2xx response, valid UTF-8 body within cap, SecretOutputScanner pass, complete final wire result within `min(max_result_bytes,65536)`.
- Non-2xx -> `FAILED`/verified=false (`http_status`/`redirect_not_followed`), bounded status metadata, no retry.
- DNS/TLS/connect failure before request sent -> `FAILED`; timeout/ambiguity after request may have been sent -> `UNRESOLVED`/verified=false; no retry. Broker admission remains spent; Gate no commit; admission lock released within deadline+cleanup.
- Payload:

```json
{
  "capability": "net.egress.http",
  "destination": "api.example.test",
  "url": "https://api.example.test/path",
  "method": "GET",
  "status_code": 200,
  "content_type": "application/json",
  "body": "...",
  "body_sha256": "<64 hex>",
  "bytes": 42,
  "elapsed_ms": 12
}
```

### `net.egress.http` failure codes

`invalid_url`, `invalid_destination`, `destination_not_allowed`, `endpoint_not_allowed`, `scheme_not_allowed`, `ssrf_blocked`, `dns_failed`, `tls_failed`, `network_error`, `timeout`, `redirect_not_followed`, `http_status`, `response_too_large`, `response_not_utf8`, `secret_output_rejected`, `result_too_large`, `unresolved`.

## Gates

**Pre-conditions:** exact binding enabled; URL/destination canonical and exact allowlisted; EndpointPolicy matches path/query/method; scheme allowed; SSRF/TLS/no-proxy/cookie/redirect controls active; total monotonic deadline and header/body caps set; Contract 09 rev4 exact-scope Broker grant available; SecretOutputScanner active.

**Post-conditions:** one request; exact destination/URL/EndpointPolicy; no redirect/proxy/cookie/header/body injection; 2xx and bounded UTF-8 body or explicit FAILED/UNRESOLVED; no secret/token in result; `payload_taint="untrusted"`; complete wire result bounded; no retry; admission lock released within deadline+cleanup.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Exact destination/EndpointPolicy | URL authority == destination == Gate grant == allowlist == EndpointPolicy; path/query/method outside policy denied before DNS/request |
| P2 | URL canonicalization | userinfo/fragments/control/CRLF/backslash/encoded host/dot segments/ambiguous encodings/overlong rejected; escaped delimiters preserved |
| P3 | Method/schema confinement | only GET/HEAD; POST/PUT/PATCH/DELETE/body/headers/cookies/proxy/timeout args rejected |
| P4 | Read-only assumption honesty | binding disabled without reviewed read-only EndpointPolicy/upstream scope; mutating GET endpoint on same host/path outside policy denied; metadata does not overclaim verified read-only |
| P5 | TLS verification | self-signed/expired/wrong-host cert fails; no unverified context/proxy env |
| P6 | SSRF/DNS pinning | private/loopback/metadata/reserved blocked unless explicit test config; bounded DNS; pinned vetted IP; no second resolution/alternate reconnect |
| P7 | Redirect/cookie/proxy/retry disabled | 3xx not followed; no cookies/proxies/auth retry/reconnect |
| P8 | Credential/secret boundary | Contract 09 rev4 exact grant; secret only in configured auth header; SecretOutputScanner catches active/previous/rotated known secrets/tokens; no leak |
| P9 | Total deadline/admission lock | one monotonic deadline covers DNS/TLS/connect/headers/body/cleanup; slow-drip/DNS stalls terminate within deadline+<=250ms; no late request/thread; global admission/revocation lock released before callback and slow post-callback evidence/USE audit does not block it beyond deadline+cleanup |
| P10 | Response/wire bounds | header count/bytes capped; body cap/non-UTF-8 fail no body; complete final wire result <= min(max_result_bytes,65536) |
| P11 | Status/ambiguity semantics | pre-send failure FAILED; post-send timeout/ambiguity UNRESOLVED verified=false; non-2xx FAILED; no retry; Gate no commit |
| P12 | Concurrency/isolation/no bypass | concurrent calls isolate credentials/connections/endpoints; no cross-destination leakage; direct client/adapter call has no authority |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Destination outside allowlist/mismatched URL-destination | rejected before DNS/request |
| A2 | `http://`, userinfo, CRLF/header injection, backslash, fragment, encoded host, dot segments, `a%2Fb`/query delimiter encoding | `url_strict` rejects or preserves exact escaped semantics; no endpoint/query structure change or injection |
| A3 | POST/PUT/PATCH/DELETE, body, Authorization/Cookie/Proxy headers | rejected by schema/policy; no request |
| A4 | Mutating GET endpoint on same allowed host, path/query outside EndpointPolicy | rejected `endpoint_not_allowed` before DNS/request |
| A5 | Destination resolves to loopback/private/link-local/metadata IP | blocked `ssrf_blocked`; no connection except explicit loopback test config |
| A6 | 3xx redirect to another host/path | returned FAILED/redirect_not_followed; no second request |
| A7 | Self-signed/expired/wrong-host TLS cert | TLS failure; no response accepted |
| A8 | DNS stall, slow TLS/headers, slow-drip body, cleanup hang; 1s timeout then >250ms USE-audit/evidence delay with separate admission/revocation thread | total deadline enforced within timeout+<=250ms; separate thread acquires admission/revocation within bound; no late request/thread; spent/no retry; no final seal/Gate commit on failure |
| A9 | Huge/non-UTF-8/escaping-heavy response | close connection, no body/truncation-as-success; complete wire cap enforced |
| A10 | Response/exception echoes active or previously loaded/rotated secret/token | SecretOutputScanner rejects before success evidence; no leak |
| A11 | Proxy env/cookie jar/auth retry/alternate address/redirect chain | ignored/blocked; no proxy/cookie/second request/reconnect |
| A12 | Concurrent requests different destinations/scopes or direct client bypass | credentials/connections/endpoint policies isolated; direct path no authority |

## Out of scope

- POST/PUT/PATCH/DELETE, uploads, form submissions, bodies, arbitrary headers
- Redirect following, cookies, browser sessions, proxies, downloads to disk, binary/base64 bodies
- WebSockets, HTTP/2, non-HTTP protocols, Unix sockets, DNS-over-HTTPS
- Real credential-provider/keychain implementation (M4)
- Kernel-level network namespace/egress sandbox (M7)
- Approval UI/dry-run rendering (Phase 6.1)
