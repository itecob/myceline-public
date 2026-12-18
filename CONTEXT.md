# Myceline

**Local, controller-governed agentic runtime.** The model infers solutions. Real code executes them. The controller decides what is allowed.

## What this is

Myceline is an agentic framework for local and hosted model inference that does not give the model authority. The model produces structured proposals; a deterministic controller (policy engine + gate + broker) decides whether each proposal executes. Every action is journaled. Every effect is verified. Every permission is explicit.

## Current state

**Phase 3.2 complete and accepted by independent review; new red-team or independent reviews default to a fresh projectless ChatGPT/Codex app thread with `nexus/auto` + High Effort. Phase 3.3 capability adapters are next. `BUILD-STATE.md` is authoritative.**

Journal, State Store, Evidence Store, Capability Registry, Policy Engine, Floor Enforcement, Gate, Broker, Executor framework, controlled filesystem adapter, and M1 demos are implemented with passing tests. Phase 3.3 capability adapters are specified and approved but not yet implemented. Nexus Auto runtime integration is planned as the final build phase.

This is the sanitized public mirror. The canonical build journal, raw review records, detailed findings register, and private evidence are kept in a private audit archive.

## Design decisions

1. **Controller = access-control subsystem** (policy engine + gate + broker). Gate = its enforcement point. Coordination plane = everything that decides and cannot act.
2. **The model has a mouth, not hands.** Its only output is a closed-schema proposal. Ambiguity = rejection, never interpretation.
3. **Single writer per state object.** Fork/join for parallel branches within a run.
4. **The gate consults the state machine directly.** State must equal expected. Transition commits as compare-and-swap.
5. **Journal is hash-chained, append-only, segment-rotated.** Corrections are new entries that supersede. Never edits.
6. **Power of Ten-inspired rules** reduce function size and bound context.
7. **Decision fatigue addressed** via presets, observe mode, and generated review.
8. **No bash capability in MVP.** Capabilities are split at the boundary where risk is uniform.
9. **Non-overridable floor is structural.** The controller is not a model-writable resource.
10. **HITL is the human's judgment of the validator.** Risk threshold, sample rate, and always-human are controller settings.

## Hardware target

Myceline targets a local workstation with one or more GPUs and sufficient system RAM for model offload. Exact machine specifications are kept private. Model-per-card is the default; cross-card pipeline parallelism and MoE offload are escalation paths.

## How to pick up from here

1. Read `AGENT-RULES.md` — including the mandatory completed-turn publication gate and public-repository guardrail order before any push.
2. Read `docs/build-plan.md` — architecture and phased build order.
3. Read `policy/floor.json` — non-overridable constraints.
4. Read `BUILD-STATE.md` — current state and next step.
5. Read the validation contract for the component being worked on.

## Default reviewer session

Every new red-team or independent review defaults to a fresh projectless ChatGPT/Codex app thread with `nexus/auto` selected and High Effort selected, using only the generated review packet. GPT reviewers are used only when the CEO explicitly requests GPT for that review.

## Completed-turn publication gate

A turn is **completed** only when the work has been independently reviewed **PASS**, approved or accepted by the CEO, is in its final state, and the agent is returning to the CEO ready to move on. Unreviewed, unapproved, or non-final work is **not** pushed to either GitHub remote.

When a turn is completed, publishing is part of being done:

1. Commit and push the reviewed work and closure records to the private archive `itecob/myceline` after private preflight and CI pass.
2. Export only public-safe files into the separate sanitized repository `itecob/myceline-public`. Never push private history or the private remote to the public remote.
3. Sanitize every public-facing file before commit. Never publish raw session IDs, local absolute paths, personal email addresses, machine specifications or fingerprints, `.private-evidence/`, raw Nexus exports or screenshots, private review records or worktrees, the private build journal, the findings register, credentials, or unfixed exploit details.
4. Run the public guardrails in the exact order required by `AGENT-RULES.md`, publish through a branch and protected pull request, wait for `validate` CI to pass, merge, and verify local `main` matches `origin/main`.
5. Record the private push, public PR/merge, and any publication limitation in the private journal and `BUILD-STATE.md`.

Returning to the CEO with "done" while either the private push or the sanitized public publication is missing is incomplete and must be reported explicitly.

## Vocabulary (locked)

| Term | Meaning |
|---|---|
| **Harness** | The runtime that hosts the model and mediates everything |
| **Orchestrator** | Owns the state machine, decides what happens next. Advisory. |
| **Scheduler** | Owns placement and timing of work. Can defer, never permit. |
| **Validator** | Checks schema, preconditions, evidence. Produces verdicts. Advisory. |
| **Evaluator** | Assesses quality (often a model). Produces data. Advisory. |
| **Policy engine** | Computes allow/deny/park from contract + grants + state. Advisory. |
| **Gate** | The enforcement point. The only component that can block execution. |
| **Broker** | Holds credentials. Mints short-lived, narrowly-scoped tokens. |
| **Executor** | Performs the effect. Fixed behavior, no discretion, idempotent. |
| **Journal** | Append-only, hash-chained record of everything that happened. |
| **Controller** | The access-control subsystem: policy engine + gate + broker. |
| **Coordination plane** | Orchestrator + scheduler + validator + evaluator + policy engine + budget + approvals. Decides, cannot act. |
| **Execution plane** | Executor + tool adapters + sandbox. Acts, cannot decide. |
| **Persistence plane** | Journal + state store + evidence store + artifact store. |
