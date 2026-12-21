"""Myceline Phosphor — Textual terminal interface (UI-only projection).

The runtime, provider, session, controller and policy layers are unchanged: this
module only re-projects authoritative ``NativeRuntime`` state as a
conversation-first Phosphor workspace (Conversation / Controller / Project /
Context), a multiline composer, a truthful status strip and a read-only
Inspector. No telemetry is invented: context-budget accounting is not
implemented in this build, so the context indicator says so explicitly.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import replace
import shlex
import uuid
from pathlib import Path

from textual.app import App, ComposeResult
from rich.markup import escape
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Collapsible,
    Footer,
    Header,
    Input,
    ListItem,
    ListView,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)

from .actions import PermissionAction, PermissionActionError
from .events import ControllerEvent
from .renderer import (
    _markup_escape,
    render_event_markup,
    render_placeholder_capabilities,
    render_project,
)
from .runtime import CapabilityRequest, NativeRuntime

SUBMIT_SHORTCUT = "enter"
WORKSPACES = {
    "conversation": "ws-conversation",
    "controller": "ws-controller",
    "project": "ws-project",
    "context": "ws-context",
}
LED_TARGETS = {
    "led-model": "controller",
    "led-inference": "controller",
    "led-context": "context",
    "led-requirements": "project",
    "led-work": "project",
    "led-continuity": "conversation",
    "led-controller": "controller",
}
CONTEXT_BUDGET_UNAVAILABLE = (
    "CONTEXT unavailable — no context-budget accounting in this build"
)


class StatusLed(Static):
    """Responsive status indicator.

    The in-place label is truthful (unknown/unavailable states are explicit);
    the complete label is always available via the tooltip and the indicator's
    own workspace, so a narrow viewport never hides state. Activation opens
    that workspace by mouse click or by Enter/Space while focused.
    """

    can_focus = True
    BINDINGS = [
        Binding("enter", "activate", "Open indicator", show=False),
        Binding("space", "activate", "Open indicator", show=False),
    ]

    def action_activate(self) -> None:
        target = LED_TARGETS.get(self.id or "")
        if target is not None:
            self.app.action_show_workspace(target)


def event_markup(event: ControllerEvent, *, event_log) -> str:
    return render_event_markup(event, event_log=event_log)


class ParameterScreen(ModalScreen[None]):
    """Permission preview and explicit confirmation for one evaluated target."""

    BINDINGS = [Binding("escape", "dismiss_preview", "Cancel", priority=True)]

    def __init__(self, action: PermissionAction) -> None:
        super().__init__()
        self.action = action

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="parameter-screen"):
            yield Static(self.action.title, classes="modal-title")
            yield Static(self.action.description, classes="modal-description")
            for parameter in self.action.parameters:
                yield Static(f"{parameter.label}{'*' if parameter.required else ''}")
                yield Input(
                    value=parameter.default or "",
                    placeholder=parameter.label,
                    id=f"param-{parameter.parameter_id}",
                )
            yield Static("", id="parameter-preview")
            yield Button("Confirm", variant="primary", id="confirm-action")
            yield Button("Cancel", variant="error", id="cancel-action")

    def on_mount(self) -> None:
        self.update_preview()

    def on_input_changed(self, event: Input.Changed) -> None:
        self.update_preview()

    def _parameters(self) -> dict[str, str]:
        return {
            parameter.parameter_id: self.query_one(f"#param-{parameter.parameter_id}", Input).value
            for parameter in self.action.parameters
        }

    def update_preview(self) -> None:
        preview = self.query_one("#parameter-preview", Static)
        app = self.app
        if not isinstance(app, MycelineApp):  # pragma: no cover - defensive
            return
        try:
            preview.update(_markup_escape(app.runtime.permission_confirmation(self.action.action_id, self._parameters())))
        except PermissionActionError as error:
            preview.update(_markup_escape(f"Not ready to confirm: {error}"))

    def action_dismiss_preview(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel-action":
            self.dismiss(None)
            return
        parameters = self._parameters()
        app = self.app
        if not isinstance(app, MycelineApp):  # pragma: no cover - defensive
            self.dismiss(None)
            return
        try:
            app.apply_action(self.action.action_id, parameters)
            if isinstance(app.screen, ParameterScreen):
                app.pop_screen()
            if isinstance(app.screen, PermissionScreen):
                app.pop_screen()
        except PermissionActionError as error:
            self.query_one("#parameter-preview", Static).update(
                _markup_escape(_markup_escape(f"ERROR fail-closed: {error}"))
            )


class PermissionScreen(ModalScreen[None]):
    """Contextual, keyboard-navigable permission action menu."""

    BINDINGS = [Binding("escape", "dismiss_menu", "Cancel", priority=True)]

    def __init__(self, actions: tuple[PermissionAction, ...]) -> None:
        super().__init__()
        self.actions = actions

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="permission-screen"):
            yield Static("Permission actions", classes="modal-title")
            yield Static(
                "Actions are derived from authoritative capability, policy, and floor eligibility.",
                classes="modal-description",
            )
            with ListView(id="action-list"):
                for action in self.actions:
                    status = "available" if action.available else "unavailable"
                    detail = action.title
                    if not action.available and action.unavailable_reason:
                        detail = f"{detail} — {action.unavailable_reason}"
                    yield ListItem(Static(f"[{action.action_id}] {detail} ({status})"))

    def on_mount(self) -> None:
        self.query_one("#action-list", ListView).focus()

    def action_dismiss_menu(self) -> None:
        self.dismiss(None)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        index = event.list_view.index
        if index is None or index >= len(self.actions):  # pragma: no cover
            return
        action = self.actions[index]
        app = self.app
        if not isinstance(app, MycelineApp):  # pragma: no cover
            return
        if not action.available:
            app.notify(action.unavailable_reason or "Action unavailable", severity="warning")
            return
        self.app.push_screen(ParameterScreen(action))


class MessageComposer(TextArea):
    """Chat keys apply only while the composer has focus, never to dialogs."""

    BINDINGS = [
        Binding("enter", "send_message", show=False, priority=True),
        Binding("shift+enter", "insert_paragraph", show=False, priority=True),
    ]

    def action_send_message(self) -> None:
        if not self.read_only:
            self.app.action_submit_composer()

    def action_insert_paragraph(self) -> None:
        if not self.read_only:
            start, end = self.selection
            self.replace("\n", start, end)


class MycelineApp(App[None]):
    """Myceline Phosphor: conversation-first, keyboard-first, truthful."""

    CSS_PATH = "tui.tcss"
    TITLE = "Myceline Phosphor"
    SUB_TITLE = "Wave 4.3 preview projection (UI-only)"
    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit", priority=True),
        Binding("ctrl+p", "permissions", "Permissions", priority=True),
        Binding("ctrl+e", "refresh_events", "Events", priority=True),
        Binding("ctrl+r", "refresh_state", "Refresh", priority=True),
        Binding("ctrl+s", "submit_composer", "Send", priority=True),
        Binding("ctrl+i", "toggle_inspector", "Inspector", priority=True),
        Binding("ctrl+1", "show_workspace('conversation')", "Conversation", priority=True),
        Binding("ctrl+2", "show_workspace('controller')", "Controller", priority=True),
        Binding("ctrl+3", "show_workspace('project')", "Project", priority=True),
        Binding("ctrl+4", "show_workspace('context')", "Context", priority=True),
    ]

    def __init__(self, runtime: NativeRuntime, *, controlled: bool = False) -> None:
        super().__init__()
        self.runtime = runtime
        self.controlled = controlled
        self._conversation_offset = 0
        self._seen_event_ids: set[str] = set()
        self._proposal_running = False
        self._view_generation = 0
        self._status_epoch = 0
        self._last_provider_status = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        if self.controlled:
            yield Static(
                "CONTROLLED SCRIPTED SESSION — NOT LIVE MODEL INFERENCE",
                id="controlled-banner",
            )
        with Horizontal(id="workspace-row"):
            with Vertical(id="primary-column"):
                with TabbedContent(initial="ws-conversation", id="workspaces"):
                    with TabPane("Conversation", id="ws-conversation"):
                        yield Static("No session", id="identity")
                        yield RichLog(id="conversation", markup=True, wrap=True)
                    with TabPane("Controller", id="ws-controller"):
                        yield Static("No local model configured", id="provider-status")
                        yield RichLog(id="controller-events", markup=True, wrap=True)
                        with Collapsible(
                            title="Latest controller request details",
                            collapsed=True,
                            id="event-details-collapsible",
                        ):
                            yield Static("No controller event selected.", id="event-details")
                    with TabPane("Project", id="ws-project"):
                        yield Static("No project", id="project-state")
                        yield Static("Permission actions: Ctrl+P", id="permissions-summary")
                        yield Static(render_placeholder_capabilities(), id="later-wave-placeholders")
                    with TabPane("Context", id="ws-context"):
                        yield Static(CONTEXT_BUDGET_UNAVAILABLE, id="context-detail")
                        yield Static(
                            "Instructional/working context blocks, tokenizer-aware budget "
                            "admission and release are not implemented in this build; "
                            "no estimate is shown rather than an invented one.",
                            id="context-note",
                        )
                yield Static(
                    "Enter = send · Shift+Enter = newline · Ctrl+S = send · "
                    "Ctrl+1..4 workspaces · Ctrl+P permissions · Ctrl+I inspector",
                    id="composer-help",
                )
                yield MessageComposer(
                    "",
                    soft_wrap=True,
                    show_line_numbers=False,
                    placeholder=(
                        "Message, or /new id title | /open id [session] | /sessions | "
                        f"/accept | /request capability resource  ({SUBMIT_SHORTCUT.upper()} to send)"
                    ),
                    id="message-input",
                )
                with Horizontal(id="status-strip"):
                    yield StatusLed("■ MODEL —", id="led-model", classes="led")
                    yield StatusLed("■ INFERENCE —", id="led-inference", classes="led")
                    yield StatusLed("■ CONTEXT —", id="led-context", classes="led")
                    yield StatusLed("■ REQUIREMENTS —", id="led-requirements", classes="led")
                    yield StatusLed("■ WORK —", id="led-work", classes="led")
                    yield StatusLed("■ CONTINUITY —", id="led-continuity", classes="led")
                    yield StatusLed("■ CONTROLLER —", id="led-controller", classes="led")
            with VerticalScroll(id="inspector"):
                yield Static("Inspector (read-only)", id="inspector-title")
                yield Static("Authorized runtime data only.", id="inspector-body")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_state()
        self.refresh_conversation()
        self.refresh_events()
        self.run_worker(self._refresh_provider_status_worker(), exclusive=False)
        self.set_interval(1.0, self.refresh_events)

    # ------------------------------------------------------------- composer

    @property
    def composer(self) -> TextArea:
        return self.query_one("#message-input", TextArea)

    def composer_text(self) -> str:
        return self.composer.text

    def set_composer_text(self, value: str) -> None:
        self.composer.load_text(value)

    def action_submit_composer(self) -> None:
        """Send from composer Enter, or the retained Ctrl+S shortcut."""

        value = self.composer.text
        self.composer.load_text("")
        line = value.strip()
        if not line:
            return
        try:
            self.handle_command(line)
        except Exception as error:
            self.conversation_log.write(
                _markup_escape(f"ERROR fail-closed: {type(error).__name__}: {error}")
            )
        self.refresh_state()
        self.refresh_conversation()
        self.refresh_events()

    def handle_command(self, line: str) -> None:
        if line.startswith("/new "):
            try:
                parts = shlex.split(line)
            except ValueError as error:
                raise PermissionActionError(f"invalid quoted command: {error}") from error
            if len(parts) < 3:
                raise PermissionActionError("usage: /new <project-id> <title...>")
            project = self.runtime.create_project(parts[1], " ".join(parts[2:]))
            self.runtime.open_session(project.project_id)
            self.reset_views()
            self.conversation_log.write(
                _markup_escape(f"Created project {project.project_id} and opened a new session.")
            )
            return
        if line.startswith("/open "):
            parts = line.split()
            if len(parts) < 2 or len(parts) > 3:
                raise PermissionActionError("usage: /open <project-id-or-prefix> [session-id]")
            session = self.runtime.open_session(parts[1], session_id=parts[2] if len(parts) == 3 else None)
            self.reset_views()
            self.conversation_log.write(
                _markup_escape(f"Opened {'resumed' if session.resumed else 'new'} session {session.session_id}; "
                f"previous={session.previous_session_id or '(none)'}.")
            )
            return
        if line == "/sessions" or line.startswith("/sessions "):
            parts = shlex.split(line)
            if len(parts) > 2:
                raise PermissionActionError("usage: /sessions [project-id-or-prefix]")
            if len(parts) == 2:
                project = self.runtime.projects.resolve(parts[1])
            elif self.runtime.session is not None:
                project = self.runtime.session.project
            else:
                raise PermissionActionError("usage: /sessions [project-id-or-prefix] (or open a session first)")
            for item in project.sessions:
                state = "closed" if item.closed_at_utc else "open"
                self.conversation_log.write(
                    _markup_escape(f"{item.session_id} ({state}) last={item.last_seen_at_utc} project={project.project_id}")
                )
            return
        if line == "/provider":
            self.run_worker(self._provider_report_worker(), exclusive=False)
            return
        if line.startswith("/propose "):
            if self.runtime.session is None:
                raise PermissionActionError("No session is open.")
            if self._proposal_running:
                self.notify("Local inference is already running; wait for it to complete", severity="warning")
                return
            prompt = line[len("/propose "):].strip()
            if not prompt:
                raise PermissionActionError("usage: /propose <text...>")
            request_id = f"model-{uuid.uuid4().hex[:12]}"
            origin_session_id = self.runtime.session.session_id
            origin_project_id = self.runtime.session.project.project_id
            view_generation = self._view_generation
            self._proposal_running = True
            self._status_epoch += 1
            proposal_epoch = self._status_epoch
            self.run_worker(
                self._propose_worker(
                    prompt,
                    request_id,
                    origin_session_id=origin_session_id,
                    origin_project_id=origin_project_id,
                    view_generation=view_generation,
                    proposal_epoch=proposal_epoch,
                ),
                exclusive=False,
            )
            return
        if line.startswith("/work-add "):
            if self.runtime.session is None:
                raise PermissionActionError("No session is open.")
            item = self.runtime.add_work_item(line.split(" ", 1)[1])
            self.conversation_log.write(_markup_escape(f"Work item {item.item_id}: {item.title} ({item.status})"))
            return
        if line.startswith("/work-status "):
            parts = line.split()
            if len(parts) != 3:
                raise PermissionActionError("usage: /work-status <item-id> <status>")
            item = self.runtime.set_work_item_status(parts[1], parts[2])
            self.conversation_log.write(_markup_escape(f"Work item {item.item_id} human-managed status: {item.status}"))
            return
        if line.startswith("/work-current "):
            parts = line.split()
            if len(parts) != 2:
                raise PermissionActionError("usage: /work-current <item-id>")
            self.runtime.set_current_work_item(parts[1])
            self.conversation_log.write(_markup_escape(f"Current work item: {parts[1]}"))
            return
        if line == "/accept":
            if self.runtime.session is None:
                raise PermissionActionError("No session is open.")
            project = self.runtime.session.accept_requirements()
            self.conversation_log.write(
                f"Requirements accepted at {project.requirements.accepted_at_utc}."
            )
            return
        if line.startswith("/request "):
            parts = line.split()
            if len(parts) < 3:
                raise PermissionActionError("usage: /request <capability> <resource>")
            if self.runtime.session is None:
                raise PermissionActionError("No session is open.")
            self.runtime.evaluate_capability(
                CapabilityRequest(
                    request_id=f"req-{parts[1]}-{parts[2]}",
                    capability=parts[1],
                    resource=parts[2],
                )
            )
            return
        if self.runtime.session is None:
            raise PermissionActionError("No session open. Use /new or /open first.")
        response = self.runtime.session.say(line)
        self.conversation_log.write(_markup_escape(response.reply))
        if response.proposed_contract:
            self.conversation_log.write(_markup_escape(response.proposed_contract))

    # ----------------------------------------------------------- navigation

    def action_show_workspace(self, name: str) -> None:
        self.query_one("#workspaces", TabbedContent).active = WORKSPACES[name]

    def on_click(self, event) -> None:
        """Status LED activation opens its context workspace (keyboard or mouse)."""

        target = LED_TARGETS.get(getattr(event.widget, "id", None) or "")
        if target is not None:
            self.action_show_workspace(target)

    def action_toggle_inspector(self) -> None:
        inspector = self.query_one("#inspector", VerticalScroll)
        inspector.display = not inspector.display
        if inspector.display:
            self.refresh_inspector()

    # -------------------------------------------------------------- workers

    def reset_views(self) -> None:
        self.conversation_log.clear()
        self.controller_log.clear()
        self._conversation_offset = 0
        self._seen_event_ids = set()
        self._view_generation += 1
        self.query_one("#event-details", Static).update("No controller event selected.")

    async def _provider_status_snapshot(self):
        return await asyncio.to_thread(self.runtime.provider_status)

    async def _refresh_provider_status_worker(self) -> None:
        if self._proposal_running:
            return
        epoch = self._status_epoch
        status = await self._provider_status_snapshot()
        if epoch != self._status_epoch or self._proposal_running:
            return
        self._last_provider_status = status
        self.query_one("#provider-status", Static).update(_markup_escape(status.render()))
        self._refresh_leds(status)

    async def _provider_report_worker(self) -> None:
        if self._proposal_running:
            self.notify(
                "Local inference is active; provider status will refresh when it completes",
                severity="information",
            )
            return
        epoch = self._status_epoch
        status = await self._provider_status_snapshot()
        if epoch != self._status_epoch or self._proposal_running:
            return
        rendered = status.render()
        self._last_provider_status = status
        self.query_one("#provider-status", Static).update(_markup_escape(rendered))
        self.conversation_log.write(_markup_escape(rendered))
        self._refresh_leds(status)

    def _originating_view_is_active(
        self, *, origin_session_id: str, origin_project_id: str, view_generation: int
    ) -> bool:
        current_session = self.runtime.session
        return (
            current_session is not None
            and current_session.session_id == origin_session_id
            and current_session.project.project_id == origin_project_id
            and self._view_generation == view_generation
        )

    async def _propose_worker(
        self,
        prompt: str,
        request_id: str,
        *,
        origin_session_id: str,
        origin_project_id: str,
        view_generation: int,
        proposal_epoch: int,
    ) -> None:
        status_widget = self.query_one("#provider-status", Static)
        try:
            status = await self._provider_status_snapshot()
            if proposal_epoch != self._status_epoch:
                return
            if not status.available:
                self._last_provider_status = status
                status_widget.update(_markup_escape(status.render()))
                self._refresh_leds(status)
                if self._originating_view_is_active(
                    origin_session_id=origin_session_id,
                    origin_project_id=origin_project_id,
                    view_generation=view_generation,
                ):
                    self.conversation_log.write(_markup_escape(
                        "ERROR fail-closed: LocalModelError: local model provider is unavailable"
                    ))
                return
            progress = status if status.inference_state == "controlled_fixture" else replace(
                status, inference_state="running", detail="local inference in progress"
            )
            self._last_provider_status = progress
            status_widget.update(_markup_escape(progress.render()))
            self._refresh_leds(progress)
            proposal = await asyncio.to_thread(
                self.runtime.propose, prompt, request_id=request_id
            )
            if self._originating_view_is_active(
                origin_session_id=origin_session_id,
                origin_project_id=origin_project_id,
                view_generation=view_generation,
            ):
                self.conversation_log.write(_markup_escape(
                    f"MODEL PROPOSAL — NOT AUTHORITY · request={proposal.proposal_id} · "
                    f"run={proposal.run_id} · principal={proposal.principal} · "
                    f"capability={proposal.capability} · resource={proposal.resource} · "
                    f"arguments={proposal.arguments}"
                ))
            else:
                self.notify(
                    "Discarded stale model proposal after session switch",
                    severity="warning",
                )
        except Exception as error:
            if self._originating_view_is_active(
                origin_session_id=origin_session_id,
                origin_project_id=origin_project_id,
                view_generation=view_generation,
            ):
                self.conversation_log.write(_markup_escape(
                    f"ERROR fail-closed: {type(error).__name__}: {error}"
                ))
        finally:
            try:
                self._status_epoch += 1
                final_epoch = self._status_epoch
                final_status = await self._provider_status_snapshot()
                if final_epoch == self._status_epoch:
                    self._last_provider_status = final_status
                    status_widget.update(_markup_escape(final_status.render()))
                    self._refresh_leds(final_status)
            finally:
                self._proposal_running = False

    # --------------------------------------------------------------- actions

    def apply_action(self, action_id: str, parameters: dict[str, str]) -> None:
        self.runtime.apply_permission_action(action_id, parameters, confirm=True)
        self.notify(f"Applied {action_id}")
        self.refresh_state()
        self.refresh_events()

    def action_permissions(self) -> None:
        if self.runtime.session is None:
            self.notify("Open a session and evaluate a request first", severity="warning")
            return
        try:
            actions = self.runtime.permission_actions()
        except PermissionActionError as error:
            self.notify(str(error), severity="warning")
            return
        self.push_screen(PermissionScreen(actions))

    def action_refresh_events(self) -> None:
        self.refresh_events()

    def action_refresh_state(self) -> None:
        self.refresh_state()
        self.refresh_conversation()

    # --------------------------------------------------------------- widgets

    @property
    def conversation_log(self) -> RichLog:
        return self.query_one("#conversation", RichLog)

    @property
    def controller_log(self) -> RichLog:
        return self.query_one("#controller-events", RichLog)

    def _provider_status(self):
        return self._last_provider_status

    def _controller_attention(self) -> bool:
        """True while an authoritative event still awaits a human decision."""

        if self.runtime.session is None:
            return False
        project_id = self.runtime.session.project.project_id
        events = self.runtime.recent_events(limit=100, project_id=project_id)
        decided = {
            event.request_id
            for event in events
            if event.authority_source == "human_decision"
        }
        return any(
            event.state in {"DENIED", "PARKED"} and event.request_id not in decided
            for event in events
        )

    def refresh_state(self) -> None:
        identity = self.query_one("#identity", Static)
        project_state = self.query_one("#project-state", Static)
        permissions = self.query_one("#permissions-summary", Static)
        if self.runtime.session is None:
            identity.update("No session — use /new or /open")
            project_state.update("No project")
            permissions.update("Permission actions: open a session and evaluate a request first")
            self._refresh_leds(self._provider_status())
            return
        session = self.runtime.session
        project = session.project
        pending = session._pending_question()
        identity.update(_markup_escape(
            f"Project {project.project_id} · Session {session.session_id} · "
            f"{'resumed' if session.resumed else 'new'} · "
            f"previous={session.previous_session_id or '(none)'} · "
            f"pending={pending.question_id if pending else 'none'}"
        ))
        state_text = render_project(project, active_session_id=session.session_id)
        if pending:
            state_text += f"\nPending clarification: {pending.question}"
        project_state.update(_markup_escape(state_text))
        try:
            actions = self.runtime.permission_actions()
            available = [item.action_id for item in actions if item.available]
            permissions.update(f"Available permission actions: {', '.join(available) or '(none)'}")
        except PermissionActionError:
            permissions.update("Permission actions: evaluate a request first")
        self._refresh_leds(self._provider_status())
        self.refresh_inspector()

    def _refresh_leds(self, status=None) -> None:
        if status is None:
            status = self._provider_status()
        if status is not None and status.available:
            model = f"MODEL {status.model_id} ({status.provider_id})"
            inference = f"INFERENCE {status.inference_state}"
        elif status is not None:
            model = "MODEL unconfigured"
            inference = f"INFERENCE {status.inference_state}"
        else:
            model = "MODEL unknown (not sampled)"
            inference = "INFERENCE unknown (not sampled)"
        session = self.runtime.session
        if session is None:
            requirements = "REQUIREMENTS none (no session)"
            work = "WORK none (no session)"
            continuity = "CONTINUITY no session"
        else:
            project = session.project
            requirements = (
                f"REQUIREMENTS accepted {project.requirements.accepted_at_utc}"
                if project.requirements.accepted_at_utc
                else "REQUIREMENTS pending acceptance"
            )
            work = (
                f"WORK {project.current_work_item_id}"
                if project.current_work_item_id
                else "WORK none"
            )
            continuity = (
                f"CONTINUITY {session.session_id} "
                f"prev={session.previous_session_id or '(none)'}"
            )
        controller = (
            "CONTROLLER attention — decision pending"
            if self._controller_attention()
            else "CONTROLLER quiet"
        )
        labels = {
            "led-model": model,
            "led-inference": inference,
            "led-context": CONTEXT_BUDGET_UNAVAILABLE,
            "led-requirements": requirements,
            "led-work": work,
            "led-continuity": continuity,
            "led-controller": controller,
        }
        for led_id, label in labels.items():
            led = self.query_one(f"#{led_id}", StatusLed)
            led.update(_markup_escape(f"■ {label}"))
            # Full, truthful label stays reachable even when the narrow
            # viewport clips the in-place text.
            led.tooltip = label

    def refresh_inspector(self) -> None:
        inspector = self.query_one("#inspector", VerticalScroll)
        if not inspector.display:
            return
        lines = ["READ-ONLY · authorized runtime data only", ""]
        status = self._provider_status()
        lines.append(status.render() if status is not None else "Provider status: not yet sampled")
        session = self.runtime.session
        if session is None:
            lines.append("No session open.")
        else:
            lines.append("")
            lines.append(render_project(session.project, active_session_id=session.session_id))
        self.query_one("#inspector-body", Static).update(_markup_escape("\n".join(lines)))

    def refresh_conversation(self) -> None:
        if self.runtime.session is None:
            return
        turns = self.runtime.session.project.conversation
        for turn in turns[self._conversation_offset :]:
            prefix = "CONTROLLED " if turn.get("controlled") else ""
            role = turn.get("role", "system").upper()
            self.conversation_log.write(
                f"{prefix}{role}: {escape(turn.get('content', ''))}"
            )
        self._conversation_offset = len(turns)

    def refresh_events(self) -> None:
        project_id = self.runtime.session.project.project_id if self.runtime.session else None
        events = self.runtime.recent_events(limit=100, project_id=project_id)
        for event in reversed(events):
            if event.event_id in self._seen_event_ids:
                continue
            self.controller_log.write(event_markup(event, event_log=self.runtime.events))
            self._seen_event_ids.add(event.event_id)
        if events:
            self.query_one("#event-details", Static).update(
                event_markup(events[0], event_log=self.runtime.events)
            )
        self.refresh_state()


def main() -> int:
    parser = argparse.ArgumentParser(description="Myceline Phosphor Textual TUI")
    parser.add_argument("--workspace", default=".myceline-runtime")
    parser.add_argument("--controlled", action="store_true")
    args = parser.parse_args()
    runtime = NativeRuntime(Path(args.workspace))
    app = MycelineApp(runtime, controlled=args.controlled)
    try:
        app.run()
    finally:
        runtime.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
