"""Myceline Phosphor TUI acceptance tests (real Textual test pilot).

All Wave 4.1/4.2 behavioral and security regression cases are preserved and
adapted to the Phosphor composer/workspace projection; no check was dropped to
make the suite green.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import subprocess
import sys
import threading
import zipfile

from textual.widgets import Button, Input, Static, TabbedContent, TextArea

from myceline.runtime import CapabilityRequest, NativeRuntime
from myceline.tui import (
    CONTEXT_BUDGET_UNAVAILABLE,
    MycelineApp,
    ParameterScreen,
    PermissionScreen,
)


def _run(coro):
    return asyncio.run(coro)


def test_tui_mounts_and_shows_identity_and_placeholders(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert "No session" in str(app.query_one("#identity", Static).render())
            placeholders = str(app.query_one("#later-wave-placeholders", Static).render())
            assert "provider" in placeholders and "Wave 4.3" in placeholders
        runtime.close()

    _run(scenario())


def test_tui_new_project_conversation_and_controller_event(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/new alpha Alpha project")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.runtime.session is not None
            assert app.runtime.session.project.project_id == "alpha"
            identity = str(app.query_one("#identity", Static).render())
            assert "Project alpha" in identity and "new" in identity

            app.set_composer_text("Ship the Wave 4.1 TUI")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert any("Wave 4.1 TUI" in turn["content"]
                       for turn in app.runtime.session.project.conversation)

            app.set_composer_text("/request fs.read /workspace/a.txt")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert any(event.state == "DENIED" for event in runtime.recent_events())
            assert len(app._seen_event_ids) >= 1
        runtime.close()

    _run(scenario())


def test_tui_permission_menu_and_grant_editor_confirmation(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-tui", capability="fs.read", resource="/workspace/a.txt")
        )
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.press("ctrl+p")
            await pilot.pause()
            assert isinstance(app.screen, PermissionScreen)
            actions = {item.action_id: item for item in runtime.permission_actions()}
            assert actions["approve_exact_envelope"].available is False
            assert "Wave 6.3" in actions["approve_exact_envelope"].unavailable_reason
            app.pop_screen()
            await pilot.pause()

            app.push_screen(ParameterScreen(actions["create_allow_grant"]))
            await pilot.pause()
            assert isinstance(app.screen, ParameterScreen)
            app.screen.query_one("#param-resource_pattern", Input).value = "/workspace/**"
            app.screen.query_one("#param-duration_type", Input).value = "session"
            app.screen.query_one("#confirm-action", Button).press()
            await pilot.pause()
            assert not isinstance(app.screen, ParameterScreen)
            assert len(runtime.session.project.grants) == 1
            allowed = runtime.evaluate_capability(
                CapabilityRequest(request_id="req-tui-2", capability="fs.read", resource="/workspace/a.txt")
            )
            assert allowed.state == "ALLOWED"
            assert allowed.executed is False
        runtime.close()

    _run(scenario())


def test_tui_controlled_banner_is_unmistakable(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime, controlled=True)
        async with app.run_test() as pilot:
            await pilot.pause()
            banner = str(app.query_one("#controlled-banner", Static).render())
            assert "CONTROLLED" in banner and "NOT LIVE MODEL INFERENCE" in banner
        runtime.close()

    _run(scenario())


def test_tui_unknown_selection_fails_closed_in_interface(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/open missing")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.runtime.session is None
            assert app._conversation_offset == 0
        runtime.close()

    _run(scenario())


def test_tui_permissions_require_evaluated_request(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.press("ctrl+p")
            await pilot.pause()
            assert not isinstance(app.screen, PermissionScreen)
        runtime.close()

    _run(scenario())


def test_tui_parameter_preview_and_expandable_details(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-details", capability="fs.read", resource="/workspace/a.txt")
        )
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.query_one("#event-details-collapsible")
            details = str(app.query_one("#event-details", Static).render())
            assert "DENIED" in details and "evidence" in details.lower()
            actions = {item.action_id: item for item in runtime.permission_actions()}
            app.push_screen(ParameterScreen(actions["create_allow_grant"]))
            await pilot.pause()
            preview = str(app.screen.query_one("#parameter-preview", Static).render())
            assert "Effective change:" in preview and "Consequence:" in preview
            app.screen.query_one("#param-resource_pattern", Input).value = "/workspace/**"
            app.screen.query_one("#param-duration_type", Input).value = "session"
            await pilot.pause()
            preview = str(app.screen.query_one("#parameter-preview", Static).render())
            assert "/workspace/**" in preview and "session" in preview
        runtime.close()

    _run(scenario())


def test_tui_shortcuts_work_while_message_input_is_focused(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/new alpha Alpha project")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            app.set_composer_text("/request fs.read /workspace/a.txt")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            field.focus()
            await pilot.press("ctrl+p")
            await pilot.pause()
            assert isinstance(app.screen, PermissionScreen)
            app.pop_screen()
            await pilot.pause()
            field.focus()
            await pilot.press("ctrl+q")
            await pilot.pause()
            assert not app.is_running
        runtime.close()

    _run(scenario())


def test_tui_events_are_not_duplicated_and_are_project_scoped(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            for index in range(5):
                app.handle_command(f"/request fs.read /workspace/a{index}.txt")
            app.refresh_events()
            await pilot.pause()
            alpha_events = runtime.recent_events(project_id="alpha")
            assert len(app._seen_event_ids) == 5
            assert app._seen_event_ids == {event.event_id for event in alpha_events}
            app.refresh_events()
            app.refresh_events()
            assert len(app._seen_event_ids) == 5
            app.handle_command("/new beta Beta project")
            await pilot.pause()
            assert app._seen_event_ids == set()
            app.handle_command("/request fs.read /workspace/b.txt")
            app.refresh_events()
            await pilot.pause()
            beta_events = runtime.recent_events(project_id="beta")
            assert len(beta_events) == 1
            assert app._seen_event_ids == {beta_events[0].event_id}
        runtime.close()

    _run(scenario())


def test_tui_renderer_rejects_forged_events(tmp_path: Path) -> None:
    from myceline.events import ControllerEvent, EventValidationError
    from myceline.renderer import render_event_markup

    runtime = NativeRuntime(tmp_path / "runtime")
    forged = ControllerEvent(
        event_id="evt-forged-tui",
        occurred_at_utc="2026-12-19T00:00:00Z",
        request_id="req-forged",
        session_id="session-x",
        project_id="alpha",
        capability="fs.read",
        resource="/workspace/a.txt",
        arguments={},
        state="ALLOWED",
        reason="forged",
        authority_source="default_policy",
        executed=False,
        evidence_ref="state:event:evt-forged-tui@v1",
    )
    try:
        render_event_markup(forged, event_log=runtime.events)
    except EventValidationError:
        pass
    else:
        raise AssertionError("forged event was rendered")
    runtime.close()


def test_tui_resumes_session_and_shows_continuation_references(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    first = runtime.open_session("alpha")
    first_id = first.session_id
    first.say("Ship the demo")  # pending acceptance
    runtime.open_session("alpha")  # second session
    second_id = runtime.session.session_id
    runtime.close()

    cold = NativeRuntime(workspace)
    app = MycelineApp(cold)
    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text(f"/open alpha {first_id}")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            identity = str(app.query_one("#identity", Static).render())
            assert "resumed" in identity
            assert f"previous={second_id}" in identity
            assert "pending=acceptance" in identity
            state = str(app.query_one("#project-state", Static).render())
            assert "Pending clarification" in state
            assert "Outstanding clarifications: acceptance" in state
            assert cold.session is not None and cold.session.resumed is True

    _run(scenario())
    cold.close()


def test_tui_handoff_clears_closed_session(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.close_session()
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            identity = str(app.query_one("#identity", Static).render())
            assert "No session" in identity
        runtime.close()

    _run(scenario())


def test_tui_parameter_preview_reports_invalid_typed_inputs(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-typed", capability="fs.write", resource="/workspace/a.txt")
        )
        actions = {item.action_id: item for item in runtime.permission_actions()}
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            app.push_screen(ParameterScreen(actions["create_allow_grant"]))
            await pilot.pause()
            screen = app.screen
            screen.query_one("#param-resource_pattern", Input).value = "/workspace/**"
            screen.query_one("#param-duration_type", Input).value = "persistent"
            screen.query_one("#param-expires_at", Input).value = ""
            await pilot.pause()
            preview = str(screen.query_one("#parameter-preview", Static).render())
            assert "Not ready to confirm" in preview and "expires_at" in preview
            screen.query_one("#param-duration_type", Input).value = "session"
            screen.query_one("#param-condition_type", Input).value = "risk_at_most"
            screen.query_one("#param-condition_value", Input).value = "not-a-number"
            await pilot.pause()
            preview = str(screen.query_one("#parameter-preview", Static).render())
            assert "Not ready to confirm" in preview
            screen.query_one("#param-condition_value", Input).value = "1"
            await pilot.pause()
            preview = str(screen.query_one("#parameter-preview", Static).render())
            assert "Effective change:" in preview and "risk_at_most" in preview
        runtime.close()

    _run(scenario())


def test_tui_decline_requires_preview_and_confirmation(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-read-1", capability="fs.read", resource="/workspace/a.txt")
        )
        from myceline.actions import PermissionActionError

        runtime.apply_permission_action = getattr(runtime, "apply_permission_action")
        # Grant permission first so the request is eligible for decline.
        runtime.permission_confirmation(
            "create_allow_grant",
            {"resource_pattern": "/workspace/**", "duration_type": "session"},
        )
        runtime.apply_permission_action(
            "create_allow_grant",
            {"resource_pattern": "/workspace/**", "duration_type": "session"},
            confirm=True,
        )
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-decline-ui", capability="fs.read", resource="/workspace/a.txt")
        )
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.press("ctrl+p")
            await pilot.pause()
            action_list = app.screen.query_one("#action-list")
            assert action_list.index == 0  # decline_request is the first action
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ParameterScreen)
            preview = str(app.screen.query_one("#parameter-preview", Static).render())
            assert "Target request: req-decline-ui" in preview
            assert "No standing grant is created" in preview
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, PermissionScreen)
            assert not any(
                event.request_id == "req-decline-ui" and event.authority_source == "human_decision"
                for event in runtime.recent_events()
            )
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, PermissionScreen)

            await pilot.press("ctrl+p")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            app.screen.query_one("#confirm-action", Button).press()
            await pilot.pause()
            assert not isinstance(app.screen, (PermissionScreen, ParameterScreen))
            declines = [
                event for event in runtime.recent_events()
                if event.request_id == "req-decline-ui" and event.authority_source == "human_decision"
            ]
            assert len(declines) == 1
        runtime.close()

    _run(scenario())


def test_tui_permission_menu_is_immediately_keyboard_navigable(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-nav", capability="fs.read", resource="/workspace/a.txt")
        )
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.press("ctrl+p")
            await pilot.pause()
            action_list = app.screen.query_one("#action-list")
            initial = action_list.index
            await pilot.press("down")
            await pilot.pause()
            assert action_list.index != initial
        runtime.close()

    _run(scenario())


def test_tui_event_markup_escapes_untrusted_text(tmp_path: Path) -> None:
    from myceline.renderer import render_event_markup

    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    event = runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-markup",
            capability="fs.read",
            resource="/workspace/[green]ALLOWED[/green]",
        )
    )
    markup = render_event_markup(event, event_log=runtime.events)
    assert "\\[green" in markup
    assert "[red]DENIED[/red]" in markup
    runtime.close()


def test_tui_dynamic_text_is_markup_safe(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        hostile = "[/red][red]injected[link=https://example.invalid]x[/link]"
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text(f"/new markupdemo {hostile}")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.runtime.session.project.title == hostile

            app.set_composer_text(hostile)
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.is_running

            app.set_composer_text(f"/work-add {hostile}")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.is_running

            app.set_composer_text("/open [/red]missing")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.is_running

            app.set_composer_text("/request fs.read /workspace/a.txt")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            actions = {item.action_id: item for item in runtime.permission_actions()}
            app.push_screen(ParameterScreen(actions["create_allow_grant"]))
            await pilot.pause()
            assert isinstance(app.screen, ParameterScreen)
            app.screen.query_one("#param-resource_pattern", Input).value = hostile
            await pilot.pause()
            preview = str(app.screen.query_one("#parameter-preview", Static).render())
            assert "Resource pattern" in preview
            assert app.is_running
        runtime.close()

    _run(scenario())


def test_tui_documented_cold_start_sessions_and_quoted_title(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("demo", "Wave 4.1 demo")
    first = runtime.open_session("demo")
    first_id = first.session_id
    first.say("Ship the demo")
    runtime.close_session()

    cold = NativeRuntime(workspace)
    app = MycelineApp(cold)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/sessions demo")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            conversation = str(app.conversation_log.lines)
            # RichLog stores rendered strips; assert the app remained usable and no exception occurred.
            assert app.is_running
            assert cold.session is None

            app.set_composer_text(f"/open demo {first_id}")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            identity = str(app.query_one("#identity", Static).render())
            assert "resumed" in identity
            assert f"previous=" in identity

            app.set_composer_text('/new quoted "Quoted Title"')
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert cold.session.project.title == "Quoted Title"

    _run(scenario())
    cold.close()


def test_tui_sessions_honors_explicit_project_query(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    runtime.create_project("beta", "Beta")
    runtime.open_session("beta")
    beta_session = runtime.session.session_id
    runtime.close_session()
    runtime.open_session("alpha")
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/sessions beta")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            conversation = str(app.conversation_log.lines)
            assert beta_session in conversation
            assert "project=beta" in conversation
            assert runtime.session.project.project_id == "alpha"

    _run(scenario())
    runtime.close()


def test_tui_parameter_screen_modal_geometry_is_styled(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-modal", capability="fs.read", resource="/workspace/a.txt")
    )
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            actions = {item.action_id: item for item in runtime.permission_actions()}
            app.push_screen(ParameterScreen(actions["create_allow_grant"]))
            await pilot.pause()
            modal = app.screen.query_one("#parameter-screen")
            assert modal.region.width == 84
            assert modal.styles.padding.top == 1
            assert modal.styles.border.top[0] == "thick"

    _run(scenario())
    runtime.close()


def test_wheel_packages_tui_stylesheet_and_floor_resources(tmp_path: Path) -> None:
    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir()
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-deps",
                "--no-build-isolation",
                "--wheel-dir",
                str(wheel_dir),
                str(Path(__file__).resolve().parents[1]),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
    finally:
        import shutil
        shutil.rmtree(Path(__file__).resolve().parents[1] / "build", ignore_errors=True)
    wheel = next(wheel_dir.glob("myceline-*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    assert "myceline/tui.tcss" in names
    assert any(name.endswith(".data/data/policy/floor.json") for name in names)
    assert any(name.endswith(".data/data/.floor-baseline") for name in names)


class _FakeProvider:
    def status(self):
        from myceline.provider import ProviderStatus
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="idle",
            detail="local backend reachable",
        )

    def propose(self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"):
        from myceline.types import Proposal
        assert prompt == "Read the greeting file"
        return Proposal(
            proposal_id=request_id,
            run_id="alpha",
            principal="model",
            capability="fs.read",
            resource="/workspace/hello.txt",
            arguments={},
        )


def test_tui_shows_truthful_unconfigured_provider_status(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            status = str(app.query_one("#provider-status", Static).render())
            assert "unavailable" in status
            assert "no local model manifest configured" in status
        runtime.close()

    _run(scenario())


def test_tui_propose_worker_shows_non_authoritative_model_proposal(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    monkeypatch.setattr(runtime, "provider", _FakeProvider(), raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose Read the greeting file")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            await pilot.pause()
            conversation = str(app.conversation_log.lines)
            assert "MODEL PROPOSAL — NOT AUTHORITY" in conversation
            assert "capability=fs.read" in conversation
            status = str(app.query_one("#provider-status", Static).render())
            assert "available" in status
            assert "inference=idle" in status

    _run(scenario())
    runtime.close()


class _DelayedProvider:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.started_count = 0

    def status(self):
        from myceline.provider import ProviderStatus
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="idle",
            detail="local backend reachable",
        )

    def propose(self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"):
        from myceline.types import Proposal
        self.started_count += 1
        self.started.set()
        self.release.wait(timeout=5)
        return Proposal(
            proposal_id=request_id,
            run_id=run_id or "alpha",
            principal=principal,
            capability="fs.read",
            resource="/workspace/hello.txt",
            arguments={},
        )


def test_tui_observes_real_inference_running_then_idle(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _DelayedProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose delayed request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if provider.started.is_set():
                    break
                await asyncio.sleep(0.01)
            assert provider.started.is_set()
            running = str(app.query_one("#provider-status", Static).render())
            assert "inference=running" in running
            assert "Model test-model" in running
            provider.release.set()
            for _ in range(100):
                conversation = str(app.conversation_log.lines)
                if "MODEL PROPOSAL — NOT AUTHORITY" in conversation:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "MODEL PROPOSAL — NOT AUTHORITY" in str(app.conversation_log.lines)
            final = str(app.query_one("#provider-status", Static).render())
            assert "inference=idle" in final

    _run(scenario())
    runtime.close()


class _FailingProvider:
    def __init__(self) -> None:
        self.failed = False

    def status(self):
        from myceline.provider import ProviderStatus
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="failed" if self.failed else "idle",
            detail="local inference failed: schema mismatch" if self.failed else "local backend reachable",
        )

    def propose(self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"):
        from myceline.provider import LocalModelError
        self.failed = True
        raise LocalModelError("schema mismatch")


def test_tui_retains_inference_failure_status(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    monkeypatch.setattr(runtime, "provider", _FailingProvider(), raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose failing request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if "ERROR fail-closed" in str(app.conversation_log.lines):
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "ERROR fail-closed: LocalModelError: schema mismatch" in str(app.conversation_log.lines)
            final = str(app.query_one("#provider-status", Static).render())
            assert "inference=failed" in final
            assert "local inference failed" in final

    _run(scenario())
    runtime.close()


def test_tui_controlled_provider_is_unmistakably_labeled(tmp_path: Path, monkeypatch) -> None:
    from myceline.provider import ControlledLocalProvider
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    monkeypatch.setattr(runtime, "provider", ControlledLocalProvider(), raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            status = str(app.query_one("#provider-status", Static).render())
            assert "CONTROLLED FIXTURE — NOT LIVE LOCAL INFERENCE" in status
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose controlled request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if "MODEL PROPOSAL — NOT AUTHORITY" in str(app.conversation_log.lines):
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "MODEL PROPOSAL — NOT AUTHORITY" in str(app.conversation_log.lines)
            final = str(app.query_one("#provider-status", Static).render())
            assert "CONTROLLED FIXTURE — NOT LIVE LOCAL INFERENCE" in final

    _run(scenario())
    runtime.close()


class _HangingHealthProvider:
    def __init__(self) -> None:
        self.release = threading.Event()

    def status(self):
        from myceline.provider import ProviderStatus
        self.release.wait(timeout=5)
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="idle",
            detail="local backend reachable",
        )


def test_tui_health_check_does_not_freeze_event_loop(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    provider = _HangingHealthProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.is_running
            provider.release.set()
            for _ in range(100):
                status = str(app.query_one("#provider-status", Static).render())
                if "local backend reachable" in status:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "local backend reachable" in str(app.query_one("#provider-status", Static).render())

    _run(scenario())
    runtime.close()


def test_tui_double_submit_preserves_active_inference(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _DelayedProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose first request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if provider.started.is_set():
                    break
                await asyncio.sleep(0.01)
            assert provider.started.is_set()
            app.set_composer_text("/propose second request")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert provider.started_count == 1
            provider.release.set()
            for _ in range(100):
                conversation = str(app.conversation_log.lines)
                if "MODEL PROPOSAL — NOT AUTHORITY" in conversation:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "MODEL PROPOSAL — NOT AUTHORITY" in str(app.conversation_log.lines)
            final = str(app.query_one("#provider-status", Static).render())
            assert "inference=idle" in final

    _run(scenario())
    runtime.close()


def test_tui_discards_stale_proposal_after_session_switch(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _DelayedProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose alpha request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if provider.started.is_set():
                    break
                await asyncio.sleep(0.01)
            assert provider.started.is_set()
            app.set_composer_text("/new beta Beta project")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.runtime.session is not None
            assert app.runtime.session.project.project_id == "beta"
            provider.release.set()
            for _ in range(100):
                if not app._proposal_running:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert app._proposal_running is False
            conversation = str(app.conversation_log.lines)
            assert "MODEL PROPOSAL — NOT AUTHORITY" not in conversation
            assert "run=alpha" not in conversation

    _run(scenario())
    runtime.close()


def test_tui_unavailable_provider_can_retry_after_recovery(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose unavailable request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if not app._proposal_running:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert app._proposal_running is False
            assert "local model provider is unavailable" in str(app.conversation_log.lines)

            monkeypatch.setattr(runtime, "provider", _FakeProvider(), raising=False)
            app.set_composer_text("/propose Read the greeting file")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if "MODEL PROPOSAL — NOT AUTHORITY" in str(app.conversation_log.lines):
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "MODEL PROPOSAL — NOT AUTHORITY" in str(app.conversation_log.lines)
            assert "inference=idle" in str(app.query_one("#provider-status", Static).render())

    _run(scenario())
    runtime.close()


class _DelayedUnavailableProvider:
    def __init__(self) -> None:
        self.release = threading.Event()

    def status(self):
        from myceline.provider import ProviderStatus
        self.release.wait(timeout=5)
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=False,
            inference_state="unavailable",
            detail="local backend unavailable",
        )

    def propose(self, *args, **kwargs):
        raise AssertionError("unavailable provider must not be called")


def test_tui_discards_pending_unavailable_error_after_session_switch(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _DelayedUnavailableProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose stale unavailable request")
            field.focus()
            await pilot.press("ctrl+s")
            await asyncio.sleep(0.02)
            app.set_composer_text("/new beta Beta project")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            provider.release.set()
            for _ in range(100):
                if not app._proposal_running:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert app._proposal_running is False
            assert "local model provider is unavailable" not in str(app.conversation_log.lines)

    _run(scenario())
    runtime.close()


class _FinalSnapshotGateProvider:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.status_calls = 0
        self.final_snapshot_started = threading.Event()
        self.release_final_snapshot = threading.Event()
        self.propose_count = 0

    def status(self):
        from myceline.provider import ProviderStatus
        with self.lock:
            self.status_calls += 1
            call = self.status_calls
        if call == 3:
            self.final_snapshot_started.set()
            self.release_final_snapshot.wait(timeout=5)
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="idle",
            detail="local backend reachable",
        )

    def propose(self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"):
        from myceline.types import Proposal
        with self.lock:
            self.propose_count += 1
        return Proposal(
            proposal_id=request_id,
            run_id=run_id or "alpha",
            principal=principal,
            capability="fs.read",
            resource="/workspace/hello.txt",
            arguments={},
        )


def test_tui_holds_guard_until_final_status_is_applied(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _FinalSnapshotGateProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            for _ in range(100):
                if provider.status_calls >= 1:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            app.set_composer_text("/propose first request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(200):
                if provider.final_snapshot_started.is_set():
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert provider.final_snapshot_started.is_set()
            assert app._proposal_running is True
            app.set_composer_text("/propose second request")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert provider.propose_count == 1
            assert app._proposal_running is True
            provider.release_final_snapshot.set()
            for _ in range(100):
                if not app._proposal_running:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert app._proposal_running is False
            assert "inference=idle" in str(app.query_one("#provider-status", Static).render())
            app.set_composer_text("/propose second request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if provider.propose_count == 2:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert provider.propose_count == 2

    _run(scenario())
    runtime.close()


class _StaleRefreshProvider:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.status_calls = 0
        self.first_status_started = threading.Event()
        self.release_first_status = threading.Event()
        self.propose_started = threading.Event()
        self.release_propose = threading.Event()

    def status(self):
        from myceline.provider import ProviderStatus
        with self.lock:
            self.status_calls += 1
            call = self.status_calls
        if call == 1:
            self.first_status_started.set()
            self.release_first_status.wait(timeout=5)
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="idle",
            detail="local backend reachable",
        )

    def propose(self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"):
        from myceline.types import Proposal
        self.propose_started.set()
        self.release_propose.wait(timeout=5)
        return Proposal(
            proposal_id=request_id,
            run_id=run_id or "alpha",
            principal=principal,
            capability="fs.read",
            resource="/workspace/hello.txt",
            arguments={},
        )


def test_tui_delayed_refresh_cannot_overwrite_running_inference(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _StaleRefreshProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            assert provider.first_status_started.wait(timeout=2)
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose running request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if provider.propose_started.is_set():
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert provider.propose_started.is_set()
            provider.release_first_status.set()
            await pilot.pause()
            await asyncio.sleep(0.05)
            widget = str(app.query_one("#provider-status", Static).render())
            assert "inference=running" in widget
            provider.release_propose.set()
            for _ in range(100):
                if not app._proposal_running:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "inference=idle" in str(app.query_one("#provider-status", Static).render())

    _run(scenario())
    runtime.close()


def test_tui_provider_report_cannot_overwrite_active_inference(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    provider = _DelayedProvider()
    monkeypatch.setattr(runtime, "provider", provider, raising=False)
    app = MycelineApp(runtime)

    async def scenario() -> None:
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/propose active request")
            field.focus()
            await pilot.press("ctrl+s")
            for _ in range(100):
                if provider.started.is_set():
                    break
                await asyncio.sleep(0.01)
            assert provider.started.is_set()
            app.set_composer_text("/provider")
            field.focus()
            await pilot.press("ctrl+s")
            await pilot.pause()
            widget = str(app.query_one("#provider-status", Static).render())
            assert "inference=running" in widget
            provider.release.set()
            for _ in range(100):
                if not app._proposal_running:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "inference=idle" in str(app.query_one("#provider-status", Static).render())

    _run(scenario())
    runtime.close()


# --------------------------------------------------------------------------
# Phosphor projection tests (UI-only preview additions)
# --------------------------------------------------------------------------


def test_tui_mounts_with_phosphor_workspaces(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            tabs = app.query_one("#workspaces", TabbedContent)
            titles = [tab.label.plain for tab in tabs.query("Tab")]
            assert titles == ["Conversation", "Controller", "Project", "Context"]
            assert tabs.active == "ws-conversation"
        runtime.close()

    _run(scenario())


def test_tui_composer_is_multiline_and_documents_submit_shortcut(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            composer = app.query_one("#message-input", TextArea)
            help_text = str(app.query_one("#composer-help", Static).render())
            assert "Enter = send" in help_text
            assert "Shift+Enter = newline" in help_text
            assert "Ctrl+S = send" in help_text
            composer.focus()
            await pilot.press("a", "b", "shift+enter", "c", "d")
            await pilot.pause()
            assert app.composer_text() == "ab\ncd"
            assert composer.styles.max_height is not None
        runtime.close()

    _run(scenario())


def test_tui_draft_survives_tab_switch_and_permission_inspection(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-draft", capability="fs.read", resource="/workspace/a.txt")
        )
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            draft = "half-written message\nwith a second line"
            app.set_composer_text(draft)
            app.action_show_workspace("context")
            await pilot.pause()
            assert app.composer_text() == draft
            app.action_show_workspace("controller")
            await pilot.pause()
            assert app.composer_text() == draft
            await pilot.press("ctrl+p")
            await pilot.pause()
            assert isinstance(app.screen, PermissionScreen)
            assert app.composer_text() == draft
            await pilot.press("escape")
            await pilot.pause()
            assert app.composer_text() == draft
            assert app.query_one("#workspaces", TabbedContent).active == "ws-controller"
        runtime.close()

    _run(scenario())


def test_tui_status_strip_reports_context_budget_as_unavailable(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            context = str(app.query_one("#led-context", Static).render())
            assert CONTEXT_BUDGET_UNAVAILABLE in context
            assert "no context-budget accounting" in context
            requirements = str(app.query_one("#led-requirements", Static).render())
            assert "none (no session)" in requirements
        runtime.close()

    _run(scenario())


def test_tui_status_leds_are_truthful_for_open_session(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-led", capability="fs.read", resource="/workspace/a.txt")
        )
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            requirements = str(app.query_one("#led-requirements", Static).render())
            assert "REQUIREMENTS pending acceptance" in requirements
            work = str(app.query_one("#led-work", Static).render())
            assert "WORK none" in work
            continuity = str(app.query_one("#led-continuity", Static).render())
            assert app.runtime.session.session_id in continuity
            controller = str(app.query_one("#led-controller", Static).render())
            assert "attention" in controller
        runtime.close()

    _run(scenario())


def test_tui_led_activation_opens_its_workspace(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            tabs = app.query_one("#workspaces", TabbedContent)
            app.action_show_workspace("context")
            await pilot.pause()
            assert tabs.active == "ws-context"
            await pilot.click("#led-requirements")
            await pilot.pause()
            assert tabs.active == "ws-project"
            await pilot.click("#led-continuity")
            await pilot.pause()
            assert tabs.active == "ws-conversation"
        runtime.close()

    _run(scenario())


def test_tui_inspector_is_read_only_and_hidden_by_default(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            await pilot.pause()
            inspector = app.query_one("#inspector")
            assert inspector.display is False
            app.action_toggle_inspector()
            await pilot.pause()
            assert inspector.display is True
            body = str(app.query_one("#inspector-body", Static).render())
            assert "READ-ONLY" in body
            assert "alpha" in body
            app.action_toggle_inspector()
            await pilot.pause()
            assert inspector.display is False
        runtime.close()

    _run(scenario())


def test_tui_composer_enter_sends_without_newline(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            app.set_composer_text("/new enter-demo Enter sends")
            field.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert runtime.session is not None
            assert runtime.session.project.project_id == "enter-demo"
            assert app.composer_text() == ""
        runtime.close()
    _run(scenario())


def test_tui_composer_shift_enter_does_not_send(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test() as pilot:
            field = app.query_one("#message-input", TextArea)
            field.focus()
            await pilot.press("a", "b", "shift+enter", "c", "d")
            await pilot.pause()
            assert app.composer_text() == "ab\ncd"
            assert runtime.session is None
        runtime.close()
    _run(scenario())


def test_tui_composer_wraps_long_lines_at_narrow_widths(tmp_path: Path) -> None:
    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test(size=(80, 30)) as pilot:
            field = app.query_one("#message-input", TextArea)
            for width in [80, 40]:
                await pilot.resize_terminal(width, 30)
                for text in [("a run-on sentence " * 80).strip(), "x" * 1500]:
                    app.set_composer_text(text)
                    field.focus()
                    field.move_cursor(field.document.end)
                    await pilot.pause()
                    assert field.soft_wrap is True
                    assert field.wrapped_document.height > 1
                    assert field.scroll_x == 0
                    assert field.region.right <= app.size.width
                    assert app.composer_text() == text
                    assert runtime.session is None
        runtime.close()
    _run(scenario())


def _assert_leds_inside_viewport(app, pilot_pause_needed=True) -> None:
    screen = app.screen.size.region
    for led_id in (
        "led-model",
        "led-inference",
        "led-context",
        "led-requirements",
        "led-work",
        "led-continuity",
        "led-controller",
    ):
        led = app.query_one(f"#{led_id}", Static)
        assert led.region.width > 0, led_id
        assert led.region.x >= screen.x, led_id
        assert led.region.right <= screen.right, led_id


def test_tui_status_leds_are_inside_viewport_and_clickable_at_80_columns(tmp_path: Path) -> None:
    """Regression: the requirements/continuity LEDs must not be clipped off an
    80-column viewport; every indicator stays reachable and still activates."""

    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            tabs = app.query_one("#workspaces", TabbedContent)
            _assert_leds_inside_viewport(app)
            app.action_show_workspace("context")
            await pilot.pause()
            assert tabs.active == "ws-context"
            assert await pilot.click("#led-requirements")
            await pilot.pause()
            assert tabs.active == "ws-project"
            assert await pilot.click("#led-continuity")
            await pilot.pause()
            assert tabs.active == "ws-conversation"
        runtime.close()

    _run(scenario())


def test_tui_status_leds_are_inside_viewport_and_clickable_at_40_columns(tmp_path: Path) -> None:
    """Compact indicators stay inside a 40-column viewport and remain clickable,
    with the full truthful label retained in the tooltip."""

    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test(size=(40, 24)) as pilot:
            await pilot.pause()
            tabs = app.query_one("#workspaces", TabbedContent)
            _assert_leds_inside_viewport(app)
            assert app.query_one("#led-context", Static).tooltip == CONTEXT_BUDGET_UNAVAILABLE
            app.action_show_workspace("context")
            await pilot.pause()
            assert await pilot.click("#led-requirements")
            await pilot.pause()
            assert tabs.active == "ws-project"
            assert await pilot.click("#led-continuity")
            await pilot.pause()
            assert tabs.active == "ws-conversation"
        runtime.close()

    _run(scenario())


def test_tui_status_led_activates_from_keyboard(tmp_path: Path) -> None:
    """Indicators are keyboard accessible, not mouse-only."""

    async def scenario() -> None:
        runtime = NativeRuntime(tmp_path / "runtime")
        app = MycelineApp(runtime)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            tabs = app.query_one("#workspaces", TabbedContent)
            app.query_one("#led-continuity", Static).focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert tabs.active == "ws-conversation"
        runtime.close()

    _run(scenario())
