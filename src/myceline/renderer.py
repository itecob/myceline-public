"""Plain-terminal and Rich-markup rendering for authoritative runtime state and events."""

from __future__ import annotations

import json
import textwrap
from typing import Iterable

from .actions import PermissionAction
from .events import ControllerEvent, EventValidationError, RuntimeEventLog
from .project_store import ProjectRecord

_PERMISSION_EVENT_CAPABILITIES = {
    "permission.grant.create",
    "permission.settings.update",
}

_STATE_COLORS = {
    "PROPOSED": "cyan",
    "ALLOWED": "green",
    "PARKED": "yellow",
    "DENIED": "red",
    "EXECUTING": "bright_cyan",
    "EXECUTED": "bright_green",
    "VERIFIED": "bright_magenta",
    "FAILED": "bright_red",
    "ACCEPTED": "bright_blue",
}
_ANSI = {
    "cyan": "\033[36m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "bright_cyan": "\033[96m",
    "bright_green": "\033[92m",
    "bright_magenta": "\033[95m",
    "bright_red": "\033[91m",
    "bright_blue": "\033[94m",
}
_RESET = "\033[0m"


def colorize(text: str, color: str, *, enabled: bool = True) -> str:
    if not enabled or color not in _ANSI:
        return text
    return f"{_ANSI[color]}{text}{_RESET}"


def _wrap(label: str, value: str, width: int = 96) -> str:
    if not value:
        return f"{label}: (not set)"
    wrapped = textwrap.fill(str(value), width=max(20, width - len(label) - 2))
    lines = wrapped.splitlines()
    if len(lines) == 1:
        return f"{label}: {lines[0]}"
    return f"{label}:\n" + "\n".join(f"  {line}" for line in lines)


def _bounded_json(value: object, limit: int = 240) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def validate_authoritative_event(
    event: object,
    *,
    event_log: RuntimeEventLog,
) -> ControllerEvent:
    if not isinstance(event, ControllerEvent):
        raise EventValidationError("renderer accepts only authoritative ControllerEvent objects")
    if event.evidence_ref is None or not event.evidence_ref.startswith("state:event:"):
        raise EventValidationError("event lacks an authoritative evidence reference")
    if not event_log.verify_event(event):
        raise EventValidationError("event is not present in the authoritative runtime event log")
    return event


def _markup_escape(text: object) -> str:
    try:
        from rich.markup import escape
    except ImportError:
        return str(text).replace("[", "\\[")
    return escape(str(text))


def _permission_fields(event: ControllerEvent, *, color: bool) -> list[str]:
    state = colorize(event.state, _STATE_COLORS[event.state], enabled=color)
    args = event.arguments
    header = (
        f"{state} {event.capability} request={event.request_id} "
        f"at={event.occurred_at_utc}"
    )
    if event.controlled:
        header = f"CONTROLLED FIXTURE — {header}"
    lines = [header, _wrap("Resource", event.resource)]
    if event.capability == "permission.settings.update":
        lines.extend([
            f"  setting={args.get('setting')}",
            f"  value={args.get('value') if 'value' in args else args.get('enabled')}",
        ])
        if "namespace" in args:
            lines.append(f"  namespace={args.get('namespace')}")
    else:
        condition = args.get("condition_type") or "(none)"
        if args.get("condition_type"):
            condition = f"{args['condition_type']}={args.get('condition_value')}"
        lines.extend([
            f"  verdict={args.get('verdict')}",
            f"  namespace={args.get('namespace')}",
            f"  resource_pattern={args.get('resource_pattern')}",
            f"  duration={args.get('duration_type')}",
            f"  expiry={args.get('expires_at') or '(none)'}",
            f"  condition={condition}",
        ])
    lines.extend([
        f"  effective_scope={args.get('effective_scope') or args.get('scope')}",
        f"  consequence={args.get('consequence')}",
        _wrap("Reason", event.reason),
        f"Authority: {event.authority_source}"
        + (f" rule={event.matched_rule_id}" if event.matched_rule_id else ""),
        f"Floor non-overridable: {'yes' if event.floor_non_overridable else 'no'}",
        f"Executed: {'yes' if event.executed else 'no'}",
        f"Execution outcome: {event.execution_outcome or '(none)'}",
        f"Verification outcome: {event.verification_outcome or '(not verified)'}",
        f"Evidence: {event.evidence_ref}",
        f"Project: {event.project_id or '(global)'} Session: {event.session_id or '(none)'}",
    ])
    return lines

def _event_fields(event: ControllerEvent, *, color: bool) -> list[str]:
    state = colorize(event.state, _STATE_COLORS[event.state], enabled=color)
    header = (
        f"{state} {event.capability} request={event.request_id} "
        f"at={event.occurred_at_utc}"
    )
    if event.controlled:
        header = f"CONTROLLED FIXTURE — {header}"
    lines = [
        header,
        _wrap("Resource", event.resource),
        _wrap("Arguments", _bounded_json(event.arguments)),
        _wrap("Reason", event.reason),
        f"Authority: {event.authority_source}"
        + (f" rule={event.matched_rule_id}" if event.matched_rule_id else ""),
        f"Floor non-overridable: {'yes' if event.floor_non_overridable else 'no'}",
        f"Executed: {'yes' if event.executed else 'no'}",
        f"Execution outcome: {event.execution_outcome or '(none)'}",
        f"Verification outcome: {event.verification_outcome or '(not verified)'}",
    ]
    if event.evidence_ref:
        lines.append(f"Evidence: {event.evidence_ref}")
    return lines


def render_event(
    event: object,
    *,
    color: bool = True,
    event_log: RuntimeEventLog,
) -> str:
    validated = validate_authoritative_event(event, event_log=event_log)
    fields = (
        _permission_fields(validated, color=color)
        if validated.capability in _PERMISSION_EVENT_CAPABILITIES
        else _event_fields(validated, color=color)
    )
    return "\n".join(fields)


def render_event_markup(
    event: object,
    *,
    event_log: RuntimeEventLog,
) -> str:
    """Rich markup used by the Textual TUI, sharing the same validation path."""
    validated = validate_authoritative_event(event, event_log=event_log)
    color = _STATE_COLORS[validated.state]
    prefix = "CONTROLLED FIXTURE — " if validated.controlled else ""
    if validated.capability in _PERMISSION_EVENT_CAPABILITIES:
        args = validated.arguments
        lines = [
            f"{prefix}[{color}]{validated.state}[/{color}] "
            f"{_markup_escape(validated.capability)} request={_markup_escape(validated.request_id)} "
            f"at={_markup_escape(validated.occurred_at_utc)}",
            f"  resource={_markup_escape(validated.resource)}",
        ]
        if validated.capability == "permission.settings.update":
            value = args.get("value") if "value" in args else args.get("enabled")
            lines.extend([
                f"  setting={_markup_escape(args.get('setting'))}",
                f"  value={_markup_escape(value)}",
            ])
            if "namespace" in args:
                lines.append(f"  namespace={_markup_escape(args.get('namespace'))}")
        else:
            condition = args.get("condition_type") or "(none)"
            if args.get("condition_type"):
                condition = f"{args['condition_type']}={args.get('condition_value')}"
            lines.extend([
                f"  verdict={_markup_escape(args.get('verdict'))}",
                f"  namespace={_markup_escape(args.get('namespace'))}",
                f"  resource_pattern={_markup_escape(args.get('resource_pattern'))}",
                f"  duration={_markup_escape(args.get('duration_type'))}",
                f"  expiry={_markup_escape(args.get('expires_at') or '(none)')}",
                f"  condition={_markup_escape(condition)}",
            ])
        lines.extend([
            f"  effective_scope={_markup_escape(args.get('effective_scope') or args.get('scope'))}",
            f"  consequence={_markup_escape(args.get('consequence'))}",
            f"  reason={_markup_escape(validated.reason)}",
            f"  authority={_markup_escape(validated.authority_source)}"
            + (f" rule={_markup_escape(validated.matched_rule_id)}" if validated.matched_rule_id else ""),
            f"  floor_non_overridable={'yes' if validated.floor_non_overridable else 'no'} "
            f"executed={'yes' if validated.executed else 'no'}",
            f"  execution_outcome={_markup_escape(validated.execution_outcome or '(none)')}",
            f"  verification_outcome={_markup_escape(validated.verification_outcome or '(not verified)')}",
            f"  evidence={_markup_escape(validated.evidence_ref)}",
            f"  project={_markup_escape(validated.project_id or '(global)')} "
            f"session={_markup_escape(validated.session_id or '(none)')}",
        ])
        return "\n".join(lines)
    lines = [
        f"{prefix}[{color}]{validated.state}[/{color}] {_markup_escape(validated.capability)} "
        f"request={_markup_escape(validated.request_id)} at={_markup_escape(validated.occurred_at_utc)}",
        f"  resource={_markup_escape(validated.resource)}",
        f"  arguments={_markup_escape(_bounded_json(validated.arguments))}",
        f"  reason={_markup_escape(validated.reason)}",
        f"  authority={_markup_escape(validated.authority_source)}"
        + (f" rule={_markup_escape(validated.matched_rule_id)}" if validated.matched_rule_id else ""),
        f"  floor_non_overridable={'yes' if validated.floor_non_overridable else 'no'} "
        f"executed={'yes' if validated.executed else 'no'}",
        f"  execution_outcome={_markup_escape(validated.execution_outcome or '(none)')}",
        f"  verification_outcome={_markup_escape(validated.verification_outcome or '(not verified)')}",
        f"  evidence={_markup_escape(validated.evidence_ref)}",
        f"  project={_markup_escape(validated.project_id or '(global)')} session={_markup_escape(validated.session_id or '(none)')}",
    ]
    return "\n".join(lines)


def render_events(
    events: Iterable[object],
    *,
    color: bool = True,
    limit: int = 20,
    event_log: RuntimeEventLog,
) -> str:
    items = tuple(events)
    if not items:
        return "No authoritative controller events recorded."
    blocks = [render_event(item, color=color, event_log=event_log) for item in items[:limit]]
    if len(items) > limit:
        blocks.append(f"... {len(items) - limit} older events omitted")
    return "\n\n".join(blocks)


def render_project(project: ProjectRecord, *, active_session_id: str | None = None) -> str:
    requirements = project.requirements
    pending = requirements.missing_required_answers()
    lines = [
        f"Project {project.project_id}: {project.title}",
        f"  Version: {project.version}  Updated: {project.updated_at_utc}",
        f"  Requirements: {requirements.status}"
        + (f" at {requirements.accepted_at_utc}" if requirements.accepted_at_utc else ""),
        _wrap("  Objective", requirements.objective or "(awaiting clarification)"),
    ]
    if pending:
        lines.append(f"  Outstanding clarifications: {', '.join(pending)}")
    else:
        lines.append("  Outstanding clarifications: none")
    if requirements.acceptance_criteria:
        lines.append("  Acceptance criteria:")
        lines.extend(f"    - {item}" for item in requirements.acceptance_criteria)
    if requirements.non_goals:
        lines.append("  Non-goals/constraints:")
        lines.extend(f"    - {item}" for item in requirements.non_goals)
    if project.work_items:
        lines.append("  Work items (human-managed, unverified):")
        for item in project.work_items:
            current = " [current]" if item.item_id == project.current_work_item_id else ""
            lines.append(f"    - {item.item_id}: {item.title} ({item.status}){current}")
    else:
        lines.append("  Work items: none")
    lines.append(f"  Risk threshold: {project.risk_threshold}")
    lines.append(
        f"  Always-human: {', '.join(project.always_human) if project.always_human else 'none'}"
    )
    if project.grants:
        lines.append("  Standing grants (effective scope/duration):")
        for grant in project.grants:
            expiry = grant.expires_at or "(none)"
            condition = grant.condition_type or "(none)"
            if grant.condition_type:
                condition = f"{grant.condition_type}={grant.condition_value}"
            scope = project.grant_scopes.get(grant.grant_id)
            if scope is None:
                status = "once-unused" if grant.duration_type == "once" else "active"
            elif grant.duration_type in {"session", "this_run"}:
                if active_session_id is None:
                    status = "inactive-no-active-session"
                elif scope == active_session_id:
                    status = "active-in-creating-session"
                else:
                    status = "inactive-other-session"
            else:
                status = "active"
            if grant.expires_at and grant.expires_at <= _now_iso():
                status = "expired"
            consequence = (
                "standing ALLOW; explicit DENY and floor still take precedence"
                if grant.verdict == "ALLOW"
                else "standing DENY; overrides matching ALLOW, never the floor"
            )
            lines.append(
                f"    - {grant.grant_id} {grant.verdict} {grant.namespace} {grant.resource_pattern} "
                f"duration={grant.duration_type} expiry={expiry} condition={condition} "
                f"status={status} consequence={consequence}"
            )
    else:
        lines.append("  Standing grants: none")
    lines.append(f"  Sessions: {len(project.sessions)}")
    return "\n".join(lines)


def render_session(
    project: ProjectRecord,
    session_id: str,
    resumed: bool,
    *,
    previous_session_id: str | None = None,
    pending_question: str | None = None,
) -> str:
    status = "resumed" if resumed else "new"
    requirements = "accepted" if project.requirements.accepted else "clarification"
    lines = [
        f"Session {session_id} ({status}) — project {project.project_id} — requirements {requirements}",
        f"Previous session/checkpoint: {previous_session_id or '(none)'}",
        f"Pending clarification: {pending_question or '(none)'}",
    ]
    if project.current_work_item_id:
        lines.append(f"Current work item: {project.current_work_item_id}")
    return "\n".join(lines)


def render_action_menu(actions: Iterable[PermissionAction]) -> str:
    lines = ["Permission actions (derived from authoritative eligibility):"]
    for action in actions:
        state = "available" if action.available else "unavailable"
        lines.append(f"  {action.action_id}: {action.title} [{state}]")
        if not action.available and action.unavailable_reason:
            lines.append(f"    Reason: {action.unavailable_reason}")
        if action.parameters:
            params = ", ".join(
                f"{item.parameter_id}{'*' if item.required else ''}" for item in action.parameters
            )
            lines.append(f"    Parameters: {params}")
    lines.append("  (* required; unavailable controls are never enabled)")
    return "\n".join(lines)


def render_placeholder_capabilities() -> str:
    return (
        "Model identity and inference status: use `provider` / `/provider`\n"
        "Context budget: not available until Wave 4.3"
    )


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
