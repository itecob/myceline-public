# AI assistance and prior-work disclosure

## AI assistance

Myceline is being built with substantial AI assistance through Fireworks Nexus and the ChatGPT desktop coding agent.

AI assistance has been used for:

- Architecture exploration
- Contract drafting
- Repository scaffolding
- Policy design
- Documentation
- Test design
- Evidence workflow design

The human builder directs the work, chooses the scope, reviews decisions, and is responsible for the submitted result.

## Model category and Nexus usage

**Primary implementation surface:** Fireworks Nexus Auto. Build work is requested as `nexus/auto`; the router chooses the served model. Native Nexus evidence is captured privately with `scripts/capture_nexus_evidence.py`. The sanitized public route summary is at `docs/hackathon/evidence/model-usage-summary.json`; raw request-level evidence and raw session identifiers remain private.

Observed served models in the captured Nexus Auto session include Fireworks-hosted open-weight models:

- `glm-5p3-flash`
- `deepseek-v4p1-flash-1017-ultrafast`
- `kimi-k3p1-pro-ultrafast`
- `glm-5p3`

**Independent reviews (external to Nexus Auto):** under a temporary CEO policy dated 2026-12-16, GPT reviewers accessed through the Codex harness perform all new reviews, including routine, Gate, and milestone reviews, to conserve Fireworks/Nexus tokens for implementation and runtime use. Recorded GPT reviewer labels include GPT-6-Luna and GPT-6.1-Sol at the effort stated in each review record. These GPT reviews are not counted as Nexus Auto activity and are attributed separately in the model attribution ledger. Historical reviews performed under the `nexus/auto` label remain recorded as such for the commits they reviewed.

**Runtime integration:** Nexus Auto runtime integration is planned as the final build phase (Phase 9). Until that phase lands, Nexus Auto is the primary build-time inference surface, not yet a runtime model provider inside the controller.

## Prior work

The project builds on general ideas from:

- NASA's Power of Ten rules
- Append-only accounting journals
- Capability-based security
- Policy-as-code
- State-machine workflows
- Existing agent sandbox and gate research, including Pawl, Interdict, BARBICAN, and related agent-entitlement projects

No third-party source code has been copied into this repository at the time of this writing. If that changes, the source, license, and contribution will be recorded here before submission.

## What the team built during the buildathon

- Myceline architecture and terminology
- Controller / gate / policy model
- Validation contracts
- Repository recovery and preflight system
- Hackathon evidence workflow
- Default independent review protocol and pinned review-worktree workflow
- Myceline icon and project identity

This section will be updated before submission with the final list of implemented components.
