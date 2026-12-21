"""Wave 4.1 headless terminal interface tests."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from myceline.runtime import NativeRuntime
from myceline.terminal import TerminalInterface

REPO = Path(__file__).resolve().parents[1]


def _interface(tmp_path: Path) -> tuple[NativeRuntime, TerminalInterface]:
    runtime = NativeRuntime(tmp_path / "runtime")
    return runtime, TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)


def test_headless_terminal_import_does_not_require_textual() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src")
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.modules['rich']=None; sys.modules['textual']=None; "
            "import myceline.terminal; assert sys.modules.get('textual') is None and sys.modules.get('rich') is None; print('ok')",
        ],
        cwd=REPO,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_headless_new_say_answer_accept_state(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    assert "Session" in interface.execute("new alpha Alpha project")
    assert "Objective recorded" in interface.execute("say Ship the Wave 4.1 demo")
    assert "human acceptance required" in interface.execute(
        "answer acceptance The TUI launches and events render"
    )
    assert "Requirements accepted" in interface.execute("accept")
    state = interface.execute("state")
    assert "Project alpha: Alpha project" in state
    assert "Requirements: accepted" in state
    assert "provider" in state and "Wave 4.3" in state
    runtime.close()


def test_headless_project_selection_fail_closed(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    interface.execute("new alpha Alpha")
    interface.execute("new alpha-2 Second alpha")
    output = interface.execute("open alp")
    assert "AmbiguousProjectSelection" in output
    missing = interface.execute("open missing")
    assert "ProjectNotFound" in missing
    runtime.close()


def test_headless_request_and_permission_actions(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    interface.execute("new alpha Alpha")
    denied = interface.execute("request fs.read /workspace/a.txt")
    assert "DENIED" in denied and "Executed: no" in denied
    permissions = interface.execute("permissions")
    assert "create_allow_grant" in permissions
    assert "approve_exact_envelope" in permissions
    assert "Wave 6.3" in permissions
    assert "set_taint_state" in permissions
    preview = interface.execute(
        "act create_allow_grant resource_pattern=/workspace/** duration_type=session"
    )
    assert "Consequence:" in preview and "confirmation" in preview.lower() or "confirm" in preview.lower()
    applied = interface.execute(
        "confirm create_allow_grant resource_pattern=/workspace/** duration_type=session"
    )
    assert "ACCEPTED" in applied
    allowed = interface.execute("request fs.read /workspace/a.txt")
    assert "ALLOWED" in allowed and "Executed: no" in allowed
    runtime.close()


def test_headless_confirm_requires_matching_act(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    interface.execute("new alpha Alpha")
    interface.execute("request fs.read /workspace/a.txt")
    output = interface.execute(
        "confirm create_allow_grant resource_pattern=/workspace/** duration_type=session"
    )
    assert "run a permission preview before confirmation" in output
    runtime.close()


def test_headless_events_and_persistence_across_restart(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    interface = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    created = interface.execute("new alpha Alpha")
    session_id = next(part for part in created.split() if part.startswith("session-"))
    interface.execute("say Ship the demo")
    interface.execute("request fs.read /workspace/a.txt")
    events = interface.execute("events 5")
    assert "DENIED fs.read" in events
    assert "Evidence: state:event:" in events
    runtime.close()

    cold = NativeRuntime(workspace)
    cold_interface = TerminalInterface(cold, input_fn=lambda _: "quit", output_fn=lambda _: None)
    state = cold_interface.execute(f"open alpha {session_id}")
    assert "Session" in state and "resumed" in state
    cold.close()


def test_headless_unknown_command_and_quit(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    assert "Unknown command" in interface.execute("bogus")
    assert "Goodbye" in interface.execute("quit")
    runtime.close()


def test_headless_tui_launch_fails_closed_without_textual(tmp_path: Path, monkeypatch) -> None:
    runtime, interface = _interface(tmp_path)
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name in {"tui", "myceline.tui"} or name.endswith(".tui"):
            raise ImportError("No module named 'textual'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    output = interface.execute("tui")
    assert "Textual is not installed" in output
    runtime.close()


def test_headless_work_state_commands_persist(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    interface = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    interface.execute("new alpha Alpha")
    added = interface.execute("work-add Build the TUI")
    item_id = next(part.rstrip(":") for part in added.split() if part.startswith("wi-"))
    assert "status: active" in interface.execute(f"work-status {item_id} active")
    assert "Current work item" in interface.execute(f"work-current {item_id}")
    runtime.close()

    cold = NativeRuntime(workspace)
    cold_interface = TerminalInterface(cold, input_fn=lambda _: "quit", output_fn=lambda _: None)
    cold_interface.execute("open alpha")
    state = cold_interface.execute("state")
    assert item_id in state and "(active)" in state
    cold.close()


def test_headless_handoff_clears_closed_session(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    interface.execute("new alpha Alpha")
    assert runtime.session is not None
    interface._close_session()
    assert runtime.session is None
    output = interface.execute("say hello")
    assert "No session is open" in output
    runtime.close()


def test_headless_answer_after_accept_fails_closed(tmp_path: Path) -> None:
    runtime, interface = _interface(tmp_path)
    interface.execute("new alpha Alpha")
    interface.execute("say Ship the demo")
    interface.execute("answer acceptance Tests pass")
    interface.execute("accept")
    output = interface.execute("answer objective Mutated")
    assert "SessionStateError" in output
    assert "immutable" in output
    runtime.close()


def test_headless_cold_start_projects_and_state_scope(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    interface = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    interface.execute("new alpha Alpha")
    interface.execute("request fs.read /workspace/a.txt")
    interface.execute("act create_allow_grant resource_pattern=/workspace/** duration_type=session")
    interface.execute("confirm create_allow_grant resource_pattern=/workspace/** duration_type=session")
    runtime.close()

    cold = NativeRuntime(workspace)
    cold_interface = TerminalInterface(cold, input_fn=lambda _: "quit", output_fn=lambda _: None)
    projects = cold_interface.execute("projects")
    assert "Project alpha: Alpha" in projects
    assert "ERROR fail-closed" not in projects
    assert "inactive-no-active-session" in projects

    cold_interface.execute("open alpha")
    denied = cold_interface.execute("request fs.read /workspace/a.txt")
    assert "DENIED" in denied and "default_policy" in denied
    state = cold_interface.execute("state")
    assert "inactive-other-session" in state
    assert "active-in-creating-session" not in state
    cold.close()


def test_documented_demo_default_workspace_is_ignored_and_clean(tmp_path: Path) -> None:
    script = REPO / "scripts" / "demo-wave41-tui.sh"
    script_text = script.read_text(encoding="utf-8")
    assert ".cache/myceline-wave41-demo" in script_text

    env = dict(os.environ)
    env["MYCELINE_PYTHON"] = sys.executable
    before = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO, text=True, capture_output=True, check=True
    ).stdout
    result = subprocess.run(
        [str(script), "--headless"],
        cwd=REPO,
        env=env,
        input="quit\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    after = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO, text=True, capture_output=True, check=True
    ).stdout
    assert after == before
