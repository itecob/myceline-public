# Model attribution

Attribution is a record of what actually happened, not a marketing claim.

## Rules

1. The primary implementation surface is recorded as `nexus-auto` with requested model `nexus/auto`.
2. A served model is recorded only when native Nexus telemetry provides it. Session-level aggregates are labeled `session-aggregate`; they are not attributed to individual lines or files.
3. GPT/Codex reviewers are external to Nexus Auto. They are recorded separately with the exact model and effort reported by the reviewer, and they are never counted as Nexus Auto activity.
4. Human-only actions are recorded as `human`.
5. Raw session IDs, local paths, raw usage exports, billing data, and private evidence mappings never enter the public repository. Public records use opaque run references.
6. Commit trailers make the execution surface visible in GitHub history. The CSV ledger is the canonical public index.

## Commit trailer convention

```text
Work-Order: WO-XXX
Assisted-by: Nexus Auto (requested route: nexus/auto)
Nexus-Run-Ref: run-YYYYMMDD-NN
Attribution-Role: implementation | review | docs | governance
```

For external GPT reviews:

```text
Reviewed-By: GPT <model-and-effort> (external Codex harness)
Attribution-Role: review
```

Never write `Assisted-by: Nexus Auto` for an externally selected GPT review.

## Public ledger

`docs/hackathon/evidence/attribution-ledger.csv` contains the sanitized public index. The private archive keeps the raw evidence mapping.
