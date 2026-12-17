# Hackathon compliance — Fireworks Ultra-fast Buildathon

**Project:** Myceline  
**Rules reviewed:** https://ultra-fast-buildathon.fireworks.ai/rules  
**Submission requirements:** https://ultra-fast-buildathon.fireworks.ai/what-to-submit  
**Kickoff criteria:** https://ultra-fast-buildathon.fireworks.ai/slides/12-14-26-kickoff  
**Status:** ACTIVE
**Track:** Indie
**Model option:** Nexus Auto primary implementation; GPT/Codex independent reviews (external to Nexus Auto, separately attributed)
**Coding agent:** ChatGPT desktop app through Nexus CLI
**Public repository:** https://github.com/itecob/myceline-public

## Dates and obligations

- Build window: December 14–20, 2026
- Submission deadline: December 21, 2026, 07:59 UTC
- Submission platform: HackerSquad
- Maximum team size: 5
- Track: Indie
- Model option: Nexus Auto with open and closed weights
- Disclosure: primary Nexus Auto use and external GPT/Codex reviews are declared in `docs/hackathon/disclosures.md`
- Platform requirement: meaningful use of Fireworks Nexus during the event. Nexus Auto is the primary build surface and is credited for implementation; GPT reviews are external and are not counted as Nexus usage.
- Demo video must be recorded by the builder; AI-generated video and voices are prohibited

## Required submission package

1. Project overview
2. Public GitHub repository
3. Demo video
4. Builder and track information
5. Private Nexus usage proof: redacted Nexus dashboard screenshot from each builder’s registered account, models used, usage/spend during the build window, estimated savings, and a short note connecting the activity to the project
6. Honest separation of measured results and estimates
7. Disclosure of AI assistance and third-party prior work
8. No credentials, private keys, customer data, or personal secrets in the public repo

## Judging alignment

| Criterion | Indie | Startup | Our evidence source |
|---|---:|---:|---|
| User value | 40% | — | Demo + use case |
| Business value | — | 30% | Demo + positioning |
| Market readiness | — | 25% | Setup guide + reproducibility |
| Technical execution | 30% | 20% | Tests + validation contracts + live run |
| Presentation/demo | 25% | 20% | Demo video + screenshots |
| Documentation | 5% | 5% | README + architecture + runtime evidence |

## Nexus usage evidence protocol

Nexus usage is an evidence chain, not a retroactive claim. Do this continuously.

### Native Nexus evidence commands

The Nexus CLI exposes first-party status and usage data:

```bash
nexus --version
nexus chatgpt status --json
nexus chatgpt usage --json --session "$CODEX_SESSION_ID"
```

The repository wrapper captures both privately and appends a sanitized ledger row using an opaque run reference (never a raw session ID or local path):

```bash
./scripts/capture_nexus_evidence.py --feature "..." --artifact "..." --commit "<sha>"
```

Raw usage output is written to `.private-evidence/` with mode `0600`. That directory is git-ignored. The public ledger contains only an opaque run reference, timestamps, feature, artifact, and source commit. The private mapping from run reference to raw session ID and proof file stays outside the public repository.

### Per meaningful build session

Append one row to `docs/hackathon/evidence/nexus-usage-ledger.csv`:

- `date`
- `start_utc`
- `end_utc`
- `run_ref` (opaque public reference; raw session ID stays private)
- `feature`
- `artifact`
- `source_commit`
- `attribution_scope`

### Proof files

- Save redacted screenshots of both the Nexus Analytics dashboard and the Nexus Savings dashboard with timestamps visible. The kickoff slides explicitly require both.
- Redact emails, tokens, billing data, private paths, and unrelated customers.
- Prefer exporting the native Nexus session/run ID when available.
- Save request or audit logs only if they contain no credentials.
- If Nexus exposes a verification dashboard for the event, capture that before submission.
- Do not publish raw usage proof in the public repository unless the rules require it.

### Minimum final proof bundle

Before submission, collect:

1. At least one timestamped screenshot of the Nexus Analytics dashboard during the build window.
2. At least one timestamped screenshot of the Nexus Savings dashboard during the build window.
3. At least one screenshot showing a meaningful session or run.
4. A redacted usage summary suitable for private submission.
5. The completed usage ledger.
6. Commit hashes corresponding to work performed through Nexus.
7. A short note explaining which parts of the build were made through Nexus.

### Honesty rule

Every claim must be one of:

- **Measured** — reproducible by running the command or test.
- **Observed** — visible in a screenshot or log.
- **Estimated** — clearly labeled as an estimate.

Never present an estimate as a measurement. Never manufacture usage proof. If evidence is missing, write that it is missing and collect it before submission.

## Model attribution and public repository guardrails

- Every commit records its execution surface. Primary build work is attributed to `nexus/auto`; GPT reviews are recorded as external `gpt-*` activity and are not counted as Nexus Auto usage.
- `docs/hackathon/evidence/attribution-ledger.csv` is the sanitized public ledger. Raw Nexus request data, raw session IDs, local paths, machine specifications, and internal review worktrees remain private.
- Before any push to the public repository, run in order: `./preflight.sh --strict`, `./scripts/ci.sh`, `python3 scripts/public_safety_check.py --all`, and a full-history secret scan. The public repository's pre-commit and pre-push hooks enforce the safety check; CI runs it again server-side.
- Never push from the private archive to the public remote. Export only through the sanitized public repository.

## Evidence bundle and hash-only manifest

- Public hash-only commitment: `docs/hackathon/evidence/evidence-manifest.json`.
- The private bundle contains redacted Nexus Analytics/Savings screenshots, sanitized native usage summaries, and the detailed manifest; it is submitted through the private proof channel, not published here.
- The public manifest commits to work-order IDs, public commits, opaque run references, and SHA-256 hashes of the private evidence. Raw session IDs, local paths, raw screenshots, and raw usage exports remain private.
- Attribution is session-level: native Nexus exports show requested route `nexus/auto` and served-model aggregates; they do not expose per-file or per-work-order served-model identity.

## Pre-submission checklist

- [ ] Public repo is accessible.
- [ ] README explains setup and limitations.
- [ ] Demo video shows the working system.
- [ ] Live run was recorded or screenshotted.
- [ ] Tests and validation status are current.
- [ ] Nexus usage evidence is collected privately.
- [ ] Dashboard screenshots are redacted.
- [ ] AI assistance and third-party work are disclosed.
- [ ] No secrets or private data are present.
- [ ] Public repo passes `python3 scripts/public_safety_check.py --all`.
- [ ] Full-history gitleaks and TruffleHog scans are clean before publication.
- [ ] Public repo is the sanitized mirror; the canonical audit archive is private.
- [ ] Submission is completed before December 21, 07:59 UTC.
