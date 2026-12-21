"""Headless Wave 4.1 terminal interface over the same native runtime."""

from __future__ import annotations

import argparse
import shlex
import uuid
from dataclasses import replace
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .actions import PermissionActionError
from .events import EventValidationError
from .project_store import AmbiguousProjectSelection, ProjectNotFound
from .provider import LocalModelError
from .renderer import (
    render_action_menu,
    render_event,
    render_events,
    render_placeholder_capabilities,
    render_project,
    render_session,
)
from .runtime import CapabilityRequest, NativeRuntime
from .session import SessionStateError

_HELP = """Wave 4.1 native terminal (headless; no TUI dependency)

Commands:
  help
  new <project-id> <title...>          Create a durable project.
  projects                             List durable projects.
  open <project-id-or-prefix> [sid]    Explicitly select/resume a project session.
  say <text...>                        Continue native clarification/conversation.
  answer <question-id> <text...>      Answer a clarification explicitly.
  accept                               Accept the proposed requirements contract.
  state                                Show project, requirements, and work state.
  work-add <title...>                  Add a durable work item.
  work-status <item-id> <status>       Set human-managed work status (proposed/active/blocked).
  work-current <item-id>               Select the current work item.
  events [limit]                       Show authoritative controller events.
  request <capability> <resource>     Evaluate a capability request (no execution).
  permissions                          Show contextual permission actions.
  provider                            Show local model provider status.
  propose <text...>                  Ask the local model for a structured proposal.
  act <action> [key=value ...]        Validate an action and show confirmation.
  confirm <action> [key=value ...]    Confirm and apply an action.
  placeholders                         Show later-wave capability placeholders.
  tui                                  Launch the Textual interface (requires [tui]).
  quit                                 Close the session and exit.
"""


class TerminalInterface:
    def __init__(
        self,
        runtime: NativeRuntime,
        *,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ) -> None:
        self.runtime = runtime
        self._input = input_fn
        self._output = output_fn
        self._pending_action: tuple[str, dict[str, str]] | None = None

    def run(self) -> int:
        self._output(_HELP)
        while True:
            try:
                line = self._input("myceline> ").strip()
            except EOFError:
                line = "quit"
            if not line:
                continue
            try:
                if self._dispatch(line) is False:
                    return 0
            except Exception as error:
                self._output(f"ERROR fail-closed: {type(error).__name__}: {error}")

    def execute(self, line: str) -> str:
        """Execute one command and return its text output (for automation/tests)."""
        return self._capture(line)

    def _capture(self, line: str) -> str:
        buffer: list[str] = []

        def emit(value: str) -> None:
            buffer.append(value)

        original = self._output
        self._output = emit  # type: ignore[assignment]
        try:
            self._dispatch(line)
        except Exception as error:
            buffer.append(f"ERROR fail-closed: {type(error).__name__}: {error}")
        finally:
            self._output = original  # type: ignore[assignment]
        return "\n".join(buffer)

    def _dispatch(self, line: str) -> bool | None:
        parts = shlex.split(line)
        if not parts:
            return None
        command, args = parts[0].lower(), parts[1:]
        if command in {"quit", "exit"}:
            self._close_session()
            self._output("Session closed. Goodbye.")
            return False
        if command == "help":
            self._output(_HELP)
        elif command == "new":
            self._command_new(args)
        elif command == "projects":
            self._command_projects()
        elif command == "open":
            self._command_open(args)
        elif command == "say":
            self._command_say(args)
        elif command == "answer":
            self._command_answer(args)
        elif command == "accept":
            self._command_accept()
        elif command == "state":
            self._command_state()
        elif command == "work-add":
            self._command_work_add(args)
        elif command == "work-status":
            self._command_work_status(args)
        elif command == "work-current":
            self._command_work_current(args)
        elif command == "events":
            self._command_events(args)
        elif command == "request":
            self._command_request(args)
        elif command == "permissions":
            self._command_permissions()
        elif command == "provider":
            self._command_provider()
        elif command == "propose":
            self._command_propose(args)
        elif command == "act":
            self._command_action(args, confirm=False)
        elif command == "confirm":
            self._command_action(args, confirm=True)
        elif command == "placeholders":
            self._output(render_placeholder_capabilities())
        elif command == "tui":
            self._launch_tui()
        else:
            self._output(f"Unknown command: {command}. Type help.")
        return None

    def _require_session(self):
        if self.runtime.session is None:
            raise SessionStateError("No session is open. Use new or open first.")
        return self.runtime.session

    def _close_session(self) -> None:
        self.runtime.close_session()

    def _command_new(self, args: list[str]) -> None:
        if len(args) < 2:
            raise SessionStateError("usage: new <project-id> <title...>")
        project = self.runtime.create_project(args[0], " ".join(args[1:]))
        session = self.runtime.open_session(project.project_id)
        pending = session._pending_question()
        self._output(render_session(
            session.project, session.session_id, False,
            previous_session_id=session.previous_session_id,
            pending_question=pending.question if pending else None,
        ))

    def _command_projects(self) -> None:
        projects = self.runtime.list_projects()
        if not projects:
            self._output("No projects. Use new <project-id> <title...>.")
            return
        active_session_id = self.runtime.session.session_id if self.runtime.session is not None else None
        for project in projects:
            self._output(render_project(project, active_session_id=active_session_id))

    def _command_open(self, args: list[str]) -> None:
        if not args:
            raise SessionStateError("usage: open <project-id-or-prefix> [session-id]")
        session = self.runtime.open_session(args[0], session_id=args[1] if len(args) > 1 else None)
        pending = session._pending_question()
        self._output(render_session(
            session.project, session.session_id, session.resumed,
            previous_session_id=session.previous_session_id,
            pending_question=pending.question if pending else None,
        ))

    def _command_say(self, args: list[str]) -> None:
        if not args:
            raise SessionStateError("usage: say <text...>")
        session = self._require_session()
        response = session.say(" ".join(args))
        self._output(response.reply)
        if response.proposed_contract:
            self._output(response.proposed_contract)

    def _command_answer(self, args: list[str]) -> None:
        if len(args) < 2:
            raise SessionStateError("usage: answer <question-id> <text...>")
        session = self._require_session()
        response = session.answer(args[0], " ".join(args[1:]))
        self._output(response.reply)
        if response.proposed_contract:
            self._output(response.proposed_contract)

    def _command_accept(self) -> None:
        session = self._require_session()
        project = session.accept_requirements()
        self._output(f"Requirements accepted at {project.requirements.accepted_at_utc}")

    def _command_state(self) -> None:
        session = self._require_session()
        self._output(render_project(session.project, active_session_id=session.session_id))
        self._output(render_placeholder_capabilities())

    def _command_work_add(self, args: list[str]) -> None:
        if not args:
            raise SessionStateError("usage: work-add <title...>")
        self._require_session()
        item = self.runtime.add_work_item(" ".join(args))
        self._output(f"Work item {item.item_id}: {item.title} ({item.status})")

    def _command_work_status(self, args: list[str]) -> None:
        if len(args) != 2:
            raise SessionStateError("usage: work-status <item-id> <status>")
        self._require_session()
        item = self.runtime.set_work_item_status(args[0], args[1])
        self._output(f"Work item {item.item_id} status: {item.status}")

    def _command_work_current(self, args: list[str]) -> None:
        if len(args) != 1:
            raise SessionStateError("usage: work-current <item-id>")
        self._require_session()
        self.runtime.set_current_work_item(args[0])
        self._output(f"Current work item: {args[0]}")

    def _command_events(self, args: list[str]) -> None:
        limit = 20
        if args:
            try:
                limit = int(args[0])
            except ValueError as error:
                raise SessionStateError("events limit must be an integer") from error
        project_id = self.runtime.session.project.project_id if self.runtime.session else None
        events = self.runtime.recent_events(limit=limit, project_id=project_id)
        self._output(render_events(events, color=False, limit=limit, event_log=self.runtime.events))

    def _command_request(self, args: list[str]) -> None:
        if len(args) < 2:
            raise SessionStateError("usage: request <capability> <resource> [json-args]")
        self._require_session()
        arguments: dict[str, Any] = {}
        if len(args) > 2:
            import json

            try:
                arguments = json.loads(args[2])
            except json.JSONDecodeError as error:
                raise SessionStateError("arguments must be a JSON object") from error
        event = self.runtime.evaluate_capability(
            CapabilityRequest(
                request_id=f"req-{args[0]}-{args[1]}",
                capability=args[0],
                resource=args[1],
                arguments=arguments,
            )
        )
        self._output(render_event(event, color=False, event_log=self.runtime.events))

    def _command_permissions(self) -> None:
        self._require_session()
        self._require_evaluation()
        self._output(render_action_menu(self.runtime.permission_actions()))

    def _command_provider(self) -> None:
        self._output(self.runtime.provider_status().render())

    def _command_propose(self, args: list[str]) -> None:
        if not args:
            raise SessionStateError("usage: propose <text...>")
        self._require_session()
        request_id = f"model-{uuid.uuid4().hex[:12]}"
        status = self.runtime.provider_status()
        if not status.available:
            self._output(status.render())
            raise LocalModelError("local model provider is unavailable")
        progress = status if status.inference_state == "controlled_fixture" else replace(
            status, inference_state="running", detail="local inference in progress"
        )
        self._output(progress.render())
        try:
            proposal = self.runtime.propose(" ".join(args), request_id=request_id)
        except Exception:
            self._output(self.runtime.provider_status().render())
            raise
        self._output(
            f"MODEL PROPOSAL — NOT AUTHORITY · request={proposal.proposal_id} · "
            f"run={proposal.run_id} · principal={proposal.principal} · "
            f"capability={proposal.capability} · resource={proposal.resource} · "
            f"arguments={proposal.arguments}"
        )
        self._output(self.runtime.provider_status().render())

    def _command_action(self, args: list[str], *, confirm: bool) -> None:
        if not args:
            raise PermissionActionError("usage: act <action> [key=value ...]")
        action_id = args[0]
        parameters = _parse_parameters(args[1:])
        if confirm:
            event = self.runtime.apply_permission_action(
                action_id, parameters, confirm=True
            )
            self._pending_action = None
            self._output(render_event(event, color=False, event_log=self.runtime.events))
        else:
            summary = self.runtime.permission_confirmation(action_id, parameters)
            self._pending_action = (action_id, parameters)
            self._output(summary)
            self._output("Run confirm with identical parameters and unchanged target to apply this change.")

    def _require_evaluation(self) -> None:
        if self.runtime.session is None:
            raise SessionStateError("No session is open.")
        try:
            self.runtime.permission_actions()
        except PermissionActionError:
            raise PermissionActionError(
                "Evaluate a capability request before inspecting permission actions."
            )

    def _launch_tui(self) -> None:
        try:
            from .tui import MycelineApp
        except ImportError as error:
            raise SessionStateError(
                "Textual is not installed. Install with: pip install '.[tui]'"
            ) from error
        self.runtime.close_session()
        app = MycelineApp(self.runtime)
        app.run()


def _parse_parameters(values: list[str]) -> dict[str, str]:
    parameters: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise PermissionActionError(f"parameter must be key=value: {value}")
        key, item = value.split("=", 1)
        parameters[key] = item
    return parameters


def main() -> int:
    parser = argparse.ArgumentParser(description="Myceline Wave 4.1 headless terminal")
    parser.add_argument("--workspace", default=".myceline-runtime")
    args = parser.parse_args()
    runtime = NativeRuntime(Path(args.workspace))
    interface = TerminalInterface(runtime)
    try:
        return interface.run()
    finally:
        runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())
