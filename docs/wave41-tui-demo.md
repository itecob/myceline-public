# Myceline Wave 4.1 — Native TUI demo and qualification guide

Wave 4.1 delivers a polished native conversational terminal interface and a retained headless CLI over the same durable runtime. **No model inference occurs in Wave 4.1.** Clarification is deterministic native logic; any controlled demonstration data is unmistakably labeled. Real local inference is Wave 4.2, tokenizer-aware context admission is Wave 4.3, and integrated offline model interaction is Wave 4.4.

## Install

Core headless CLI (no TUI dependency):

```bash
python3 -m pip install -e .
```

TUI dependencies (Textual is declared in `pyproject.toml` under `[project.optional-dependencies].tui`):

```bash
python3 -m pip install -e ".[dev,tui]"
```

For a disposable environment:

```bash
python3 -m venv /tmp/myceline-wave41-venv
/tmp/myceline-wave41-venv/bin/pip install -e ".[dev,tui]"
export MYCELINE_PYTHON=/tmp/myceline-wave41-venv/bin/python
```

## Launch the Textual TUI

```bash
./scripts/demo-wave41-tui.sh
```

Or directly:

```bash
PYTHONPATH=src python3 -m myceline.tui --workspace .cache/myceline-wave41-demo --controlled
```

The `--controlled` banner reads **CONTROLLED SCRIPTED SESSION — NOT LIVE MODEL INFERENCE**. The session is a deterministic native clarification session, not a model provider.

## Launch the headless CLI

```bash
PYTHONPATH=src python3 -m myceline.terminal --workspace .cache/myceline-wave41-demo
```

Or:

```bash
./scripts/demo-wave41-tui.sh --headless
```

The headless CLI does not import Textual and works without installing the optional TUI stack.

## Human-operated acceptance walkthrough

1. **Create a project and start a new session.** In the TUI input type `/new demo "Wave 4.1 demo"` (or in the CLI: `new demo "Wave 4.1 demo"`). Confirm the header shows project `demo`, the session identifier, and `new`.
2. **Complete multi-turn clarification.** Type `Ship the Wave 4.1 native TUI` (objective), then answer the acceptance question, e.g. `The TUI launches, renders events, and persists after restart`. Type `/accept` (CLI: `accept`). Confirm the requirements contract is accepted and durable.
   Optionally create and advance durable human-managed work state with `/work-add Build the TUI`, `/work-status <item-id> active`, and `/work-current <item-id>` (CLI: `work-add`, `work-status`, `work-current`). Wave 4.1 permits only `proposed`, `active`, and `blocked`; `verified`, `accepted`, and `failed` require a controller-owned evidence-backed transition in a later phase. The current work item and status survive restart.
3. **Evaluate a real capability request without execution.** Type `/request fs.read /workspace/a.txt`. The controller activity panel shows `DENIED fs.read`, reason `no matching grant`, authority `default_policy`, `Executed: no`, and a durable evidence reference. No file was read; Wave 4.1 never executes.
4. **Inspect contextual permission actions.** Press `Ctrl+P` (CLI: `permissions`). Actions are derived from the actual capability registry, policy engine, and floor evaluation. `approve_exact_envelope` is visibly unavailable with reason `Trusted exact-envelope approval is assigned to Wave 6.3`; `set_taint_state` is unavailable because taint is controller-owned. Expand **Latest controller request details** in the controller pane to inspect the latest request/decision, reason, authority source, floor status, execution status, and evidence reference.
5. **Edit a permission with confirmation.** Choose `create_allow_grant`, enter resource pattern `/workspace/**` and duration `session`, review the live confirmation preview showing scope, duration, conditions, and consequence, then Confirm. Duration semantics: `once` is consumed on the first matching ALLOW; `this_run` and `session` are bound to the creating session; `persistent` requires a valid RFC3339 expiry. Typed condition values (`risk_at_most`, `budget_under`, `before_deadline`) and expiry are validated in the preview before Confirm is accepted. The controller records a standing grant in durable project state. Re-run `/request fs.read /workspace/a.txt`; it now shows `ALLOWED` with a grant authority source and still `Executed: no`. ALLOW is never presented as execution or verification.
6. **Verify fail-closed floor behaviour.** Evaluate a request targeting the protected floor path; even with an ALLOW grant the event is `DENIED`, `authority=floor`, `floor_non_overridable=yes`.
7. **Exit completely and reopen.** Quit the TUI with `Ctrl+Q` (CLI: `quit`). Restart the interface with the same workspace. Use `/sessions demo` in the TUI to list that project’s session identifiers without opening a session, then `/open demo <session-id>` (CLI: `open demo <session-id>`) to resume a prior session. The identity panel reports new versus resumed status, the previous session/checkpoint reference, pending clarification, accepted contract, current work state, grants, and controller events recovered from authoritative durable storage.
8. **Verify unknown/ambiguous selection fails closed.** Create projects `alpha` and `alpha-2`, then try `/open alp`. The interface reports ambiguity and selects/switches nothing, with no persisted state mutation. Trying `/open missing` reports not found and mutates nothing.
9. **Inspect later-wave placeholders.** The controller pane states model identity and inference status are not available until Wave 4.2 and context budget until Wave 4.3. No placeholder is presented as live behavior.

## What is authoritative

- Project, requirements, conversation, grants, and controller events are stored in durable state under the selected workspace directory (`project-state.sqlite3`, `event-state.sqlite3`) with the real hash-chained Journal.
- Controller events are accepted by the renderer only as `ControllerEvent` objects. Forged text or dictionaries are rejected. `ALLOW` is never rendered as executed/verified.
- Permission actions are derived from the authoritative registry, policy decision, and floor result. Unavailable controls cannot be executed.
- No production exact-envelope approval, execution, isolation, or recovery is claimed in Wave 4.1.
