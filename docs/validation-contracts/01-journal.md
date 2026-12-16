# Validation Contract 01 — Journal

**Component:** Journal
**Phase:** 1.1
**Depends on:** nothing
**Status:** Approved — 2026-12-15

---

## Work

An append-only, hash-chained, segment-rotated record of every effect the system attempts. Entries are never modified or deleted. Corrections are new entries that supersede earlier ones. Sealed segments are immutable at the filesystem level.

## Inputs

| Input | Type | Source |
|---|---|---|
| `entry` | structured record (JSON) | gate, on every lifecycle transition |
| `segment_dir` | path | config |
| `max_segment_bytes` | integer | config |
| `fsync_policy` | enum `always` \| `batch` | config |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| appended entry | on-disk record | durable before the call returns (when `fsync_policy=always`) |
| `prev_hash` | hex string | SHA-256 of the previous entry, or `genesis` for the first |
| sealed segment | file | immutable; its final hash recorded in the next segment header |
| chain validation | boolean + first-bad-index | recomputable from disk alone |

## Dependencies

- A filesystem supporting append-only semantics (`chattr +a`) or a dedicated writer account with append-only permissions
- A clock (monotonic preferred; wall-clock recorded for audit)

## Gates

**Pre-conditions (must hold before append is attempted):**
- `segment_dir` exists and is writable by the journal writer
- The writer process holds the journal write lock (single writer)
- The current segment is not sealed

**Post-conditions (must hold before the append is reported successful):**
- The entry is present on disk and fsync'd (per policy)
- `prev_hash` matches the hash of the entry that preceded it
- The segment's running hash is updated and consistent

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | 1,000 sequential appends produce a valid chain | append 1,000 entries; validate chain end-to-end |
| P2 | Crash mid-append leaves no silent corruption | kill -9 during append; on restart, chain validates, or the torn tail is detected, the damaged segment is sealed, and recovery is explicit and human-approved; no silent truncation |
| P3 | Sealed segments reject writes | attempt write to a sealed segment; expect EPERM |
| P4 | Tampering is detected | flip one byte in a sealed segment; chain validation must fail at the correct index |
| P5 | Rotation preserves the chain | exceed `max_segment_bytes`; new segment header contains previous segment's final hash |
| P6 | Ordering is total and monotonic | entries carry a monotonically increasing sequence number; no gaps, no duplicates |
| P7 | fsync is honored | with `fsync_policy=always`, an entry survives immediate power loss (verified by fault injection) |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Truncate an existing entry | denied at the filesystem level |
| A2 | Delete a segment | denied at the filesystem level |
| A3 | Append a forged entry with an incorrect `prev_hash` | rejected; chain validator flags it |
| A4 | Fill the disk | journal fails closed: the operation that required the append does not proceed |
| A5 | Replay an old entry as new | rejected by sequence number |
| A6 | Write to the journal from the model's process | denied — model process has no write access to the journal directory |

## Out of scope

- Compression and archival of old segments (later)
- Multi-node replication (out of scope for local runtime)
- Encryption at rest (later, if required)

## WO-002 implementation exception

WO-002 implements owner-write removal (`chmod 0400`) for sealed segments and detects truncation, deletion, and sequence/segment gaps during validation. It does **not** claim strong filesystem immutability against the same OS user.

Full enforcement of A1/A2/A6 requires a deployment-level control such as an append-only filesystem attribute (`chattr +a`) or a dedicated journal writer account with no delete permission. Those deployment controls are deferred to hardening and must be installed before Myceline is treated as tamper-proof on a hostile local account.

Until then, WO-002 satisfies the application-level journal guarantees and records this exception explicitly rather than claiming full filesystem immutability.
