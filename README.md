# Myceline

**A local, controller-governed agentic runtime. The model proposes. The controller permits. Real code executes. The journal remembers.**

Myceline is being built for the **Fireworks Ultra-fast Buildathon** under the **Indie** track.

**Sanitized public repository:** https://github.com/itecob/myceline-public

> Current status: Phase 3.2 complete and accepted by independent GPT-Sol high review with zero findings. The controller kernel, persistence, registry, policy, floor, Gate, Broker, Executor framework, controlled filesystem adapter, and one-command demos are implemented and reviewed. Phase 3.3 capability adapters are next. M2 human authority, M3 real local model, M4 real-provider integration, and Nexus Auto runtime integration remain future work.

This public repository is a **sanitized mirror** of the working build. Raw Nexus evidence, internal review records, detailed security findings, machine specifications, and local paths remain in a private audit archive. See `docs/public-snapshot.md`.

## The problem

Local coding agents are useful, but they are usually trusted with too much authority:

- They decide what to do.
- They decide which tool to call.
- They often execute with the same permissions as the user.
- Their history can be overwritten or lost.

That is acceptable for a toy. It is not acceptable for an agent that runs unattended on a real machine.

## The idea

Myceline separates **reasoning** from **authority**.

1. A model produces a structured proposal.
2. A deterministic policy engine evaluates it.
3. A gate allows, denies, or parks the action.
4. A fixed executor performs only the approved action.
5. An append-only journal records what happened.
6. A human can review, narrow, or revoke authority.

The model has a mouth, not hands.

## What this repository contains

- `docs/build-plan.md` — system architecture and phased build order, including final Phase 9 Nexus Auto runtime integration.
- `docs/validation-contracts/` — falsifiable pass/fail contracts.
- `policy/` — non-overridable floor, schemas, preset, observe-mode examples.
- `AGENT-RULES.md` — behavioral and public-repository guardrail rules.
- `CONTEXT.md` — cold-start briefing and recovery procedure.
- `preflight.sh` — mechanical repository and guardrail checks.
- `scripts/public_safety_check.py` — deterministic public-repository content check.
- `scripts/capture_nexus_evidence.py` — sanitized Fireworks Nexus usage evidence capture.
- `docs/hackathon/` — submission compliance, disclosures, benchmark notes, milestone plan, and sanitized model attribution ledger.
- `docs/attribution/` — attribution rules and commit-trailer convention.
- `src/myceline/` — controller kernel plus journal, state store, evidence store, capability registry, policy engine, floor enforcement, Gate, Broker, Executor framework, canonicalization, and trusted inventories.
- `scripts/demo.sh` — one-command, no-GPU M1 vertical-slice demo.
- `scripts/demo-interactive.sh` — human-driven early demo over the real controller components.
- `tests/` — pytest suite run by `./scripts/ci.sh`.

## What is not implemented yet

- Phase 3.3 capability adapters: `fs.read`, `fs.write`, `git.commit`, `proc.spawn`, and `net.egress.http` under the Phase 3.2 Executor.
- Full M2–M4 minimum viable harness: human approval UI/presets/observe mode, live local model, and real-provider brokered integration.
- Orchestrator, scheduler, and multi-model support.
- Nexus Auto runtime provider adapter (Phase 9, final phase) and demo video.

## Safety model

The controller is the access-control subsystem:

- Policy engine
- Gate
- Broker

The coordination plane decides but cannot act. The execution plane acts but cannot decide. The persistence plane remembers.

Key invariants:

- Model output is a closed-schema proposal. Ambiguity is rejection, not interpretation.
- Explicit DENY always beats ALLOW.
- Consent cannot exceed the task contract or the non-overridable floor.
- The journal is append-only and hash-chained.
- The controller is not a model-writable resource.
- Privileged operations fail closed when policy or state is unavailable.

## Quick start

Run the one-command vertical-slice demo:

```bash
./scripts/demo.sh
./scripts/demo-interactive.sh
```

Install the local Git guardrails once per clone:

```bash
./scripts/install_guardrails.sh
```

Run the repository checks:

```bash
./preflight.sh --strict
./scripts/ci.sh
python3 scripts/public_safety_check.py --all
```

Capture native Nexus evidence for the current session:

```bash
./scripts/capture_nexus_evidence.py \
  --feature "What you worked on" \
  --artifact "What was produced" \
  --commit "$(git rev-parse --short HEAD)"
```

Raw Nexus evidence stays in `.private-evidence/`, which is git-ignored. The public ledger uses opaque run references only.

## Model attribution

- **Primary implementation:** Fireworks Nexus Auto, requested as `nexus/auto`. Served models are recorded only from native Nexus telemetry.
- **Independent reviews:** new red-team or independent reviews default to a fresh projectless ChatGPT/Codex app thread with `nexus/auto` selected and High Effort selected. GPT is used only when the CEO explicitly requests GPT for that review; CEO-requested GPT reviews are external to Nexus Auto and separately attributed.
- **Human:** scope, approvals, and final responsibility.

See `docs/attribution/README.md` and `docs/hackathon/evidence/attribution-ledger.csv`.

## AI assistance and prior work

Primary implementation is performed through Fireworks Nexus Auto. New red-team or independent reviews default to a fresh projectless ChatGPT/Codex app thread with `nexus/auto` + High Effort; GPT is used only when the CEO explicitly requests GPT for that review. Architecture, code, tests, and documentation are directed and approved by the human builder. Full disclosures are in `docs/hackathon/disclosures.md`.

## License

This repository is publicly visible for hackathon judging and evaluation only. It is **not open source**. See `LICENSE`.
