# Benchmark notes: what winning hackathon projects look like

## Important correction

An earlier statement that Myceline is "already better than most hackathon entries" was not supported by evidence. It was an assumption and should not have been presented as a fact. This document replaces that claim with a falsifiable benchmark.

## What can be proven

### This hackathon's scoring criteria

From the official kickoff slides:

| Criterion | Indie weight | What judges want to see |
|---|---:|---|
| User value | 40% | Who it helps and how much time or effort it saves |
| Technical execution | 30% | Run the project end to end; explain engineering choices and failure handling |
| Presentation and demo | 25% | Explain the problem and demonstrate the solution yourself |
| Documentation | 5% | Setup steps, dependencies, model settings, reproducibility |

Source: https://ultra-fast-buildathon.fireworks.ai/slides/12-14-26-kickoff

### Published Fireworks-adjacent winners

| Project | Result | Pattern |
|---|---|---|
| ProoferX | 2nd, E2B x Fireworks | Extracts code from docs, defines success, validates in a sandbox |
| KinConnect | 1st, MongoDB GenAI Hackathon | Sharp user problem: hackathon team matching |
| LazyPMs Inc. | 3rd, Agents and Compound AI Systems Hackathon | Multi-agent release-note automation |
| SubStrata | 1st + Best Use of Fireworks, Daytona HackSprint | Satellite classification plus a memory graph |
| Airlock | Best Use of CodeRabbit, Daytona HackSprint | Quarantines untrusted agent tools in a sandbox before they touch the machine |
| WebBrain | 3rd of 75, MongoDB Agentic Memory Hackathon | Browser memory with a clear demo |

Sources:

- https://fireworks.ai/blog/triple-hackathon-winner-prooferx
- https://www.linkedin.com/posts/peytonali_thanks-for-hosting-the-hackathon-check-out-activity-7487640153251926016-ImMp
- https://www.linkedin.com/posts/xiaojerry_i-had-lots-of-fun-at-the-mongodb-agentic-activity-7383038759665164288-yzTn

## What the benchmark implies

Winning projects tend to have:

1. A concrete user and a concrete pain.
2. A working end-to-end demo, not an architecture deck.
3. A visible failure-handling story.
4. A short, memorable explanation.
5. Sponsor-tool usage that materially contributed to the result.

## Where Myceline can compete

- **User value:** local agents that can be trusted with real machine access.
- **Technical execution:** deterministic controller, fail-closed behavior, hash-chained journal, adversarial tests.
- **Presentation:** a live demo of an allowed action, a denied action, a parked action, and a tamper-detection result.
- **Documentation:** validation contracts, recovery procedure, and reproducibility.

## Where Myceline is currently weak

- No working runtime demo yet.
- No demo video yet.
- Sanitized public GitHub mirror is now published; a working runtime demo is still pending.
- README-driven setup flow is in progress.
- Multi-model scheduling is not implemented.

## Falsifiable target

The claim we should be able to prove before submission:

> A judge can clone the public repository, run one documented command, and observe a model proposal being allowed, denied, parked, and journaled under deterministic policy without any model having authority to bypass the gate.

If we cannot demonstrate that, we have not earned the technical-execution claim.
