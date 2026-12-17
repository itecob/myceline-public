# Validation Contract 11 — Filesystem Capability Adapters

**Component:** Filesystem capability adapters (`fs.read`, `fs.write`)
**Phase:** 3.3
**Depends on:** 04-capability-registry, 06-floor-enforcement, 07-gate, 09-broker, 10-executor
**Status:** Approved revision 7 — 2026-12-17; independent GPT-6.1-Sol high red-team PASS at `011db3f`
**Approval record:** 2026-12-17 — CEO approved this contract at revision 7; implementation may proceed under an approved work order.

---

## Work

Implement `fs.read` and `fs.write` as exact-capability adapters beneath the Phase 3.2 Executor. Each adapter is invoked only by the Executor callback after Gate → Broker authorization and receives no `CredentialAccess` (`requires_credential=false`). Adapters operate only inside a human-configured workspace root; the model cannot select the root, escape it, choose another adapter, or supply a credential/effect key.

`fs.delete` is not promoted by Phase 3.3. The existing M1 `FilesystemAdapter`/`FilesystemExecutor` remains a controlled demo substitute and is not the Phase 3.2 Executor. Phase 3.3 does not claim OS isolation or hostile same-process confinement (M7).

## Common authority, canonicalization, and inventories

- **Workspace root:** human-configured resolved real directory; canonical prefix `/workspace/`; never derived from model arguments. The writable workspace root must be disjoint from all controller/audit/secret resources and from the immutable `/assets` executable/dependency root in `ProtectedResourceInventory`; unsafe overlap fails startup closed. Immutable assets are execute-only via exact approved `proc.spawn` and may never be read, written, committed, or cleaned up by filesystem/Git adapters.
- **Canonicalization profile:** resource uses `path_strict` from Contract 10. It must already be canonical NFC UTF-8 `/workspace/<relative>` with no `.`/`..`, empty components, backslash, percent-encoding, NUL/control, trailing slash, or silent repair. Noncanonical input is rejected before any I/O.
- **Root-anchored operations and ancestry threat boundary (resolves SOL-3):** open the configured workspace root once as a directory fd. Resolve every component relative to that root with `openat`-style `dir_fd` operations and `O_NOFOLLOW` (or an equivalent kernel-verified mechanism such as `openat2` `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`). For atomic replacement, keep the target parent directory fd pinned for temp creation, `fsync`, `os.replace(src_dir_fd=..., dst_dir_fd=...)`, and directory fsync; never clean up through a re-resolved path. Pinned directory fds identify opened directories and do **not** freeze ancestry against an external process that can rename/reparent an opened ancestor. Phase 3.2/3.3 uses the Contract 10 **reviewed-code trust model**: trusted writers are the controller/Gate/Broker/Executor/reviewed adapters and human-approved content-pinned `proc.spawn` executables; the model and any non-approved/untrusted process must have no OS write/rename/delete authority over workspace root, ancestors, or any descendant parent used for resolution/cwd/temp/replace/cleanup. Startup records actual controller uid/gid/groups and verifies configured roots/trusted inventories; same-identity controller + approved pinned child is supported, while unapproved/mutable executables or untrusted writable parents are rejected/disabled. New trusted-adapter directories preserve trusted ownership/mode/ACL. Phase 3.3 does not claim uid/gid separation or hostile-process containment; kernel enforcement remains M7. Root-anchored fd operations cover symlink/leaf/root replacement within this trust model.
- **Symlink/hard-link/regular-file checks:** reject symlink components, symlink targets, non-regular targets, and existing files with `st_nlink > 1`; verify with `fstat` on the opened fd. Reject files/directories that are not contained under the pinned root fd.
- **Protected and secret inventories:** adapters receive trusted read-only `ProtectedResourceInventory` and `SecretResourceInventory` from Contract 10. Reject any resource/target/temp/cleanup path that equals or is under any protected/secret path, even if Gate/Floor would allow it. This includes `.myceline`, `.private-evidence`, `.git`, journal segments/locks, configured StateStore/EvidenceStore/Broker database/sidecar/lock paths under ordinary names, policy/floor/baseline, controller code/config, approved executable/interpreter/dependency roots, and configured secret-bearing paths. Model arguments cannot supply or narrow these inventories.
- **No credentials / no egress:** both bindings set `requires_credential=false`, `egress=false`; Executor passes `None` to adapters. Broker still uses Contract 09 rev4 exact-scope local capability grants; Executor never forwards that local grant secret.
- **No fallback:** exact capability binding only; unknown/missing/disabled binding fails in Executor.
- **Effect identity:** `effect_key` is exact `envelope_hash`. `fs.read` is `natural`; `fs.write` is `effect_key_required` and idempotent for exact effect key/resource/content.
- **Wire limits:** `max_result_bytes` is `512..65536` and measures the complete canonical final wire `ExecutionResult` including framing/evidence_id/escaping. Adapter content budgets must account for that; no truncation-as-success.

## `fs.read`

### Metadata

| Field | Value |
|---|---|
| capability | `fs.read` |
| risk_class | `0` |
| reversibility | `read_only` |
| egress | `false` |
| dry_run | `false` |
| resource_pattern | `/workspace/**` |
| requires_credential | `false` |
| idempotency_mode | `natural` |
| payload_taint_default | `untrusted` |
| timeout_seconds | configured integer `1..30` (default `5`) |
| max_result_bytes | configured integer `512..65536` (default `65536`) |
| max_read_bytes | configured integer `1..65536` (default `65536`) |

### Input schema

```json
{"type":"object","properties":{},"required":[],"additionalProperties":false}
```

### Preconditions and bounded read

1. Exact capability `fs.read`; canonical `{}` arguments; `path_strict` resource; not protected/secret inventory.
2. Open root fd and each component with no-follow/root-anchored operations; target must be a regular file with `st_nlink == 1`, not a symlink, inside the root fd.
3. `fstat` size must be <= `max_read_bytes`; after opening, read at most `max_read_bytes + 1` bytes from the same fd. If more than `max_read_bytes` bytes are returned (including a file that grew after `fstat`), fail `resource_too_large` with no content.
4. Decode exact bytes as strict UTF-8; invalid UTF-8 fails `encoding_error` with no content.
5. Compute SHA-256 over exact bytes read; no filesystem mutation.

### Postconditions and payload

- Returned `content` decodes to exact read bytes; `bytes == len(data)`; `sha256` matches; target was not modified; `payload_taint="untrusted"` because file content may contain untrusted instructions/data.
- Complete final wire result must fit `max_result_bytes`; if escaping/framing would exceed it, fail `result_too_large` with no content.
- Payload:

```json
{"capability":"fs.read","resource":"/workspace/...","content":"...","sha256":"<64 hex>","bytes":123}
```

### `fs.read` failure codes

`invalid_resource`, `protected_resource`, `secret_resource`, `path_unsafe`, `hard_link_rejected`, `resource_not_found`, `not_regular_file`, `resource_too_large`, `encoding_error`, `read_failed`, `result_too_large`.

## `fs.write`

### Metadata

| Field | Value |
|---|---|
| capability | `fs.write` |
| risk_class | `1` |
| reversibility | `compensable` (prior content not automatically backed up; compensation is a separate authorized write) |
| egress | `false` |
| dry_run | `true` (metadata for later approval preview; execution path only runs Gate-authorized writes) |
| resource_pattern | `/workspace/**` |
| requires_credential | `false` |
| idempotency_mode | `effect_key_required` |
| payload_taint_default | `trusted` (returns only attested path/hash/bytes metadata, not content) |
| timeout_seconds | configured integer `1..60` (default `10`) |
| max_result_bytes | configured integer `512..65536` (default `65536`) |
| max_write_bytes | configured integer `1..1048576` (default `1048576`) |

### Input schema

```json
{
  "type": "object",
  "properties": {"content": {"type": "string"}},
  "required": ["content"],
  "additionalProperties": false
}
```

`content` uses Contract 10 `opaque_text`: preserve exact UTF-8 content including newlines, percent signs, and Unicode; no NFKC/path normalization/control stripping; UTF-8 byte length <= `max_write_bytes`.

### Preconditions

1. Exact capability `fs.write`; string content within byte limit; `path_strict` resource; not protected/secret inventory.
2. Pin root fd and target parent directory fd via root-anchored no-follow traversal; create missing parent directories only inside the pinned root via no-follow directory operations.
3. If target exists, it must be a regular file with `st_nlink == 1`, not a symlink; otherwise fail before writing.
4. Per-resource in-process serialization (or equivalent) prevents interleaved writes; final file is one complete authorized content.
5. Reject writes targeting approved executable/interpreter/dependency roots in `ProtectedResourceInventory`; reject any protected/secret resource.

### Atomic write and postconditions

- Create a new temp file in the pinned target directory with exclusive/no-follow semantics; write exact UTF-8 bytes; `fsync` temp fd; atomically `os.replace` using the pinned dir fd (`src_dir_fd`/`dst_dir_fd`); `fsync` the pinned directory fd. Remove temp via the same pinned dir fd on failure; never clean up through a re-resolved path.
- Repeating same effect key/resource/content leaves same final bytes and same `sha256`/`bytes`. Different content for same effect key -> `effect_key_conflict` before replacement.
- Postconditions: target exists, regular, `st_nlink == 1`, no symlink, bytes/hash match; directory durable after fsync; `payload_taint="trusted"` because only attested metadata is returned.
- Payload:

```json
{"capability":"fs.write","resource":"/workspace/...","sha256":"<64 hex>","bytes":123}
```

- Failure before atomic replace -> `FAILED`, `verified=false`, target unchanged. Failure after replace or during directory fsync -> `UNRESOLVED`, `verified=false` because effect may have occurred; never retry automatically.
- If content already matches, may return `SUCCEEDED/verified=true` with same hash/bytes; no new effect claimed.

### `fs.write` failure codes

`invalid_resource`, `protected_resource`, `secret_resource`, `path_unsafe`, `hard_link_rejected`, `invalid_content`, `content_too_large`, `not_regular_file`, `effect_key_conflict`, `write_failed`, `fsync_failed`, `postcondition_failed`, `result_too_large`.

## Gates

**Pre-conditions:** exact binding enabled; canonical request/effect key; workspace root disjoint from protected/secret inventories; root-anchored no-follow path open; protected/secret/executable-code paths rejected; content/size limits valid; no credential forwarded.

**Post-conditions:** read returns exact bounded UTF-8 content/hash with `payload_taint="untrusted"`; write leaves exact content atomically/hash with `payload_taint="trusted"`; no protected/escaped path touched; complete final wire result bounded and secret-free; errors fail closed with structured status.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Exact binding/no fallback | only Executor exact `fs.read`/`fs.write` bindings; legacy M1 executor no authority |
| P2 | Workspace containment/disjoint roots | configured root disjoint from protected/secret inventories; outside/root paths fail |
| P3 | Canonicalization rejection | `path_strict` rejects traversal, dot segments, percent-encoding, backslash, control, overlong, noncanonical; no repair |
| P4 | Root-anchored race safety | under reviewed-code trust model, symlink/leaf/root replacements and temp cleanup never read/modify outside or protected resources; deployments with untrusted writable parents/unapproved executables fail startup/disabled |
| P5 | Symlink/hard-link/regular checks | symlink component/target, non-regular, `nlink>1` fail on opened fd |
| P6 | Protected/secret/executable inventories | `.myceline`, `.private-evidence`, `.git`, journal/state/evidence/broker DB+sidecars+locks, policy/floor/baseline, controller code/config, approved executable/code/dependency roots, configured secret paths fail before effects |
| P7 | `fs.read` integrity/bounds | exact UTF-8 content, `sha256`/bytes match; file growth after fstat -> bounded read(max+1) fails no content; no mutation |
| P8 | `fs.write` atomicity/idempotency | root-fd temp+fsync+atomic replace; same effect key/content idempotent; different content conflict; no partial target |
| P9 | Failure ambiguity | pre-replace failure leaves target unchanged/FAILED; post-replace/fsync failure UNRESOLVED no retry |
| P10 | Payload taint | fs.read content `untrusted`; fs.write metadata `trusted`; execution attestation does not promote untrusted content |
| P11 | Wire/output bounds | complete final wire result <= min(max_result_bytes,65536); max_result_bytes>=512; escaping/framing counted; no truncation-as-success |
| P12 | Credential/secret isolation | no CredentialAccess forwarded; SecretOutputScanner rejects known/previous/rotated secrets/tokens before success evidence |
| P13 | Concurrency | per-resource serialization/atomic replace prevents interleaved bytes; no cross-call state |
| P14 | Legacy/delete isolation | `fs.delete`/M1 FilesystemExecutor not reachable through Phase 3.3 bindings |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Traversal/absolute/encoded/backslash/control/noncanonical path | rejected `invalid_resource`/`path_unsafe`; no I/O |
| A2 | Symlink/hard-link target or component | rejected `path_unsafe`/`hard_link_rejected`; no read/replace |
| A3 | Target `.myceline`, `.private-evidence`, `.git`, journal segment, configured state/evidence/broker DB/sidecar/lock, policy/floor/baseline, controller code/config, secret path | rejected `protected_resource`/`secret_resource` before effect, even with permissive Gate/Floor |
| A4 | Read file larger than max_read_bytes, non-UTF-8, or file growing after fstat | bounded read(max+1) fails `resource_too_large`/`encoding_error`; no content/overflow |
| A5 | Write non-string/huge/invalid UTF-8 content | rejected `invalid_content`/`content_too_large`; target unchanged |
| A6 | Target FIFO/device/symlink/non-regular/hard link | rejected `not_regular_file`/`path_unsafe`/`hard_link_rejected`; no block/hang |
| A7 | Two concurrent authorized writes same path | serialized/atomic replace; final one complete content; no interleaving |
| A8 | Failure injected after temp write before replace, or around open/temp creation | target unchanged, temp cleaned via pinned dir fd, FAILED/verified false |
| A9 | Failure injected after replace or directory fsync | UNRESOLVED/verified false; no retry/success |
| A10 | Reuse effect key with different content/resource | rejected `effect_key_conflict`; no overwrite/retry |
| A11 | Model attempts `fs.delete`/legacy executor path | no Phase 3.3 binding/authority; boundary tests reject |
| A12 | Secret/token-shaped file content/output or previous/rotated Broker credential | SecretOutputScanner rejects `secret_output_rejected`/UNRESOLVED before success evidence; no leak |
| A13 | Symlink/leaf/root replacement race; untrusted writable parent/unapproved executable deployment | within reviewed-code trust model, root-anchored fd operations reject/no outside read/write and temp cleanup safe; startup refuses untrusted writable parents/unapproved executables; same-identity approved pinned executable positive case succeeds |
| A14 | File grows after metadata validation | read(max+1) detects growth, fails closed without unbounded allocation/content |
| A15 | Model writes to approved executable/interpreter/dependency root | rejected by ProtectedResourceInventory before effect |
| A16 | Escaping-heavy content reaches final wire size limit | complete final wire accounting rejects `result_too_large`; no truncation-as-success |

## Out of scope

- `fs.delete`, directory listing/recursive delete, chmod/chown, rename/copy
- Binary/base64 file transfer, streaming large files, memory-mapped I/O
- Artifact store/Git object management
- Network egress, symlink creation, mounting, device/FIFO access
- OS/process isolation and hostile same-process confinement (M7)
- Approval UI/dry-run rendering (Phase 6.1)
