# Myceline

**A local, controller-governed workspace. The model proposes; the controller decides.**

Myceline is an evaluation-stage project for the Fireworks Ultra-fast Buildathon. It has a conversation-first terminal interface, durable projects and sessions, inspectable permission controls, and a local-only model provider for structured proposals. It is **not yet an autonomous coding agent**.

## Install — one command

Requirements: Linux or macOS, Bash, Git, curl, and Python 3.12 or newer with `venv`.

```bash
curl -fsSL https://raw.githubusercontent.com/itecob/myceline-public/main/install.sh | bash
```

The installer clones this public repository, creates a per-user virtual environment and installs the TUI dependencies. No sudo, system Python changes, shell-profile edits, model downloads or cloud credentials are required. Review `install.sh` before executing downloaded code if your environment requires it.

## Run — one command

```bash
"$HOME/.local/bin/myceline"
```

If the installer reports that the command is on PATH, `myceline` works too. State is stored outside the checkout in a persistent per-user workspace. Use `myceline --help`, `myceline --version` or `myceline --headless` for the corresponding modes.

## First session

- `/new demo My first project` creates a project and opens a session.
- Answer the objective and acceptance questions, then use `/accept` to accept the native requirements contract.
- `/request fs.read /workspace/example.txt` evaluates a real controller decision without reading a file. Denial without a grant is expected.
- Ctrl+P opens permission inspection and confirmation. A grant never overrides the floor, and ALLOW is not proof of execution.
- Enter sends; Shift+Enter inserts a newline. Long text wraps inside the multiline composer.
- Ctrl+1…4 selects Conversation, Controller, Project or Context. Ctrl+I toggles the minimal read-only Inspector. Ctrl+Q quits.
- `/sessions demo` and `/open demo <session-id>` support explicit recovery of durable state.

The native clarification workflow is deterministic. It must not be mistaken for live model conversation.

## Use a live local model

**Models and inference servers are not bundled.** Without one, the interface works but truthfully reports that proposals are unavailable.

Configure a llama.cpp-compatible backend on loopback and a validated manifest pointing to your own model file. Set `MYCELINE_MODEL_MANIFEST` to that manifest, or put `model-manifest.json` in your Myceline workspace, then run the same launch command. See [installation and model setup](docs/install.md) and [the provider manifest guide](docs/wave42-local-provider.md).

Inside an open project:

```text
/provider
/propose Prepare a read-only proposal for /workspace/hello.txt. Set capability to fs.read and resource to the complete path /workspace/hello.txt. Do not execute anything.
```

The result is **MODEL PROPOSAL — NOT AUTHORITY**. The model does not read the file, grant permissions or execute its proposal. Local provider identity, availability and inference state are reported from the actual backend. Cloud endpoints and redirects are rejected.

## Current scope and limits

Implemented components include the controller kernel, append-only journal, state/evidence storage, registry, policy/floor, Gate, Broker and Executor framework; native session/project persistence; permission evaluation and confirmation; local model manifests/proposals; headless CLI; and the incremental Phosphor interface and installation workflow.

Not claimed complete:

- tokenizer-aware context accounting and admission (shown as unavailable);
- full amber interruption animation and advanced Inspector;
- autonomous task decomposition, coding, verification/repair and continuation;
- production execution isolation, trusted exact-envelope approvals and interruption recovery;
- Fireworks Nexus as a runtime provider.

The isolated legacy demos are not production isolation or autonomous execution.

## Checks and contribution

```bash
python3 -m pip install -e '.[dev,tui]'
./scripts/install_guardrails.sh
./preflight.sh --strict
./scripts/ci.sh
python3 scripts/public_safety_check.py --all
```

The public repository uses safety hooks, full-history secret scans and a protected PR workflow with the required `validate` check. Full private audit records, raw usage evidence, review records, personal identifiers and machine configuration are intentionally excluded. See [the public snapshot boundary](docs/public-snapshot.md).

Historical development used Fireworks Nexus Auto, with additional explicitly selected DeepSeek Flash implementation and Kimi K3.1 Pro Ultra-fast independent reviews. Historical attribution is preserved; session aggregates are not per-file served-model proof. See `docs/hackathon/disclosures.md` and the public attribution records.

## License

Publicly visible for hackathon judging and evaluation. **Not open source**; see [LICENSE](LICENSE).
