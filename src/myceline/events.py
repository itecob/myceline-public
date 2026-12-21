"""Authoritative runtime controller events and their durable log."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from .journal import Journal
from .state_store import StateStore

EventState = Literal[
    "PROPOSED", "ALLOWED", "PARKED", "DENIED",
    "EXECUTING", "EXECUTED", "VERIFIED", "FAILED", "ACCEPTED",
]
_VALID_STATES = {
    "PROPOSED", "ALLOWED", "PARKED", "DENIED",
    "EXECUTING", "EXECUTED", "VERIFIED", "FAILED", "ACCEPTED",
}
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
)
_AUTHORITY_EXACT = {
    "default_policy", "floor", "always_human", "risk_threshold",
    "taint_policy", "condition", "policy_rule", "human_decision", "controller",
}


class EventValidationError(ValueError):
    """A runtime event is malformed or not authoritative."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class ControllerEvent:
    """One authoritative controller evaluation or permission transition."""

    event_id: str
    occurred_at_utc: str
    request_id: str
    session_id: str | None
    project_id: str | None
    capability: str
    resource: str
    arguments: dict[str, Any]
    state: EventState
    reason: str
    authority_source: str
    matched_rule_id: str | None = None
    floor_non_overridable: bool = False
    executed: bool = False
    execution_outcome: str | None = None
    verification_outcome: str | None = None
    evidence_ref: str | None = None
    controlled: bool = False

    def __post_init__(self) -> None:
        for field in ("event_id", "request_id", "capability", "resource", "reason", "authority_source"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value:
                raise EventValidationError(f"{field} must be a non-empty string")
        if self.state not in _VALID_STATES:
            raise EventValidationError(f"invalid event state: {self.state}")
        if not isinstance(self.arguments, dict):
            raise EventValidationError("arguments must be an object")
        if _RFC3339_RE.fullmatch(self.occurred_at_utc) is None:
            raise EventValidationError("occurred_at_utc must be an RFC3339 UTC timestamp ending in Z")
        try:
            datetime.fromisoformat(self.occurred_at_utc.replace("Z", "+00:00"))
        except ValueError as error:
            raise EventValidationError("occurred_at_utc is not a valid calendar timestamp") from error
        if not isinstance(self.executed, bool) or not isinstance(self.controlled, bool):
            raise EventValidationError("executed and controlled must be booleans")
        authority = self.authority_source
        if authority not in _AUTHORITY_EXACT and not (
            authority.startswith("grant:") and len(authority) > len("grant:")
        ):
            raise EventValidationError(f"non-authoritative event authority source: {authority}")
        if self.state == "ALLOWED":
            if self.executed or self.execution_outcome is not None or self.verification_outcome is not None:
                raise EventValidationError("ALLOW must never be recorded as executed or verified")
        elif self.state in {"PROPOSED", "PARKED", "DENIED", "EXECUTING"}:
            if self.executed or self.execution_outcome is not None or self.verification_outcome is not None:
                raise EventValidationError(f"{self.state} must not carry execution or verification outcomes")
        elif self.state == "EXECUTED":
            if not self.executed or not (self.execution_outcome or "").strip():
                raise EventValidationError("EXECUTED requires executed=true and an execution outcome")
            if self.verification_outcome is not None:
                raise EventValidationError("EXECUTED must not carry a verification outcome")
        elif self.state == "VERIFIED":
            if not self.executed or not (self.execution_outcome or "").strip():
                raise EventValidationError("VERIFIED requires executed=true and an execution outcome")
            if not (self.verification_outcome or "").strip():
                raise EventValidationError("VERIFIED requires a verification outcome")
        elif self.state == "FAILED":
            if not self.executed and self.execution_outcome is not None:
                raise EventValidationError("FAILED with executed=false must not carry an execution outcome")
            if self.executed and not (self.execution_outcome or "").strip():
                raise EventValidationError("FAILED with executed=true requires an execution outcome")
            if self.verification_outcome is not None and not self.verification_outcome.strip():
                raise EventValidationError("FAILED verification outcome must be non-empty when present")
        elif self.state == "ACCEPTED":
            if not self.executed or not (self.execution_outcome or "").strip():
                raise EventValidationError("ACCEPTED requires executed=true and an execution outcome")

    def to_state(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "event_id": self.event_id,
            "occurred_at_utc": self.occurred_at_utc,
            "request_id": self.request_id,
            "session_id": self.session_id,
            "project_id": self.project_id,
            "capability": self.capability,
            "resource": self.resource,
            "arguments": self.arguments,
            "state": self.state,
            "reason": self.reason,
            "authority_source": self.authority_source,
            "matched_rule_id": self.matched_rule_id,
            "floor_non_overridable": self.floor_non_overridable,
            "executed": self.executed,
            "execution_outcome": self.execution_outcome,
            "verification_outcome": self.verification_outcome,
            "evidence_ref": self.evidence_ref,
            "controlled": self.controlled,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "ControllerEvent":
        return cls(
            event_id=state["event_id"],
            occurred_at_utc=state["occurred_at_utc"],
            request_id=state["request_id"],
            session_id=state.get("session_id"),
            project_id=state.get("project_id"),
            capability=state["capability"],
            resource=state["resource"],
            arguments=state["arguments"],
            state=state["state"],
            reason=state["reason"],
            authority_source=state["authority_source"],
            matched_rule_id=state.get("matched_rule_id"),
            floor_non_overridable=bool(state.get("floor_non_overridable", False)),
            executed=bool(state.get("executed", False)),
            execution_outcome=state.get("execution_outcome"),
            verification_outcome=state.get("verification_outcome"),
            evidence_ref=state.get("evidence_ref"),
            controlled=bool(state.get("controlled", False)),
        )


class RuntimeEventLog:
    """Append-only event index backed by durable controller state."""

    def __init__(self, root: Path | str, journal: Journal) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._state = StateStore(
            self.root / "event-state.sqlite3",
            journal,
            authorize_write=lambda principal, _object_id: principal == "runtime",
        )

    def close(self) -> None:
        self._state.close()

    def append(self, event: ControllerEvent) -> ControllerEvent:
        if not isinstance(event, ControllerEvent):
            raise EventValidationError("only authoritative ControllerEvent objects may be recorded")
        stored = self._state.create(f"event:{event.event_id}", event.to_state(), "runtime")
        evidence_ref = f"state:event:{event.event_id}@v{stored.version}"
        finalized = ControllerEvent(
            event_id=event.event_id,
            occurred_at_utc=event.occurred_at_utc,
            request_id=event.request_id,
            session_id=event.session_id,
            project_id=event.project_id,
            capability=event.capability,
            resource=event.resource,
            arguments=event.arguments,
            state=event.state,
            reason=event.reason,
            authority_source=event.authority_source,
            matched_rule_id=event.matched_rule_id,
            floor_non_overridable=event.floor_non_overridable,
            executed=event.executed,
            execution_outcome=event.execution_outcome,
            verification_outcome=event.verification_outcome,
            evidence_ref=evidence_ref,
            controlled=event.controlled,
        )
        self._state.compare_and_swap(
            f"event:{event.event_id}", stored.version, finalized.to_state(), "runtime"
        )
        self._append_index(finalized)
        return finalized

    def get_event(self, event_id: str) -> ControllerEvent:
        record = self._state.get(f"event:{event_id}")
        return ControllerEvent.from_state(record.state)

    def verify_event(self, event: object) -> bool:
        if not isinstance(event, ControllerEvent):
            return False
        try:
            stored = self.get_event(event.event_id)
        except Exception:
            return False
        return stored == event

    def list_events(self, *, project_id: str | None = None, limit: int = 100) -> tuple[ControllerEvent, ...]:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        try:
            index = self._state.get("events:index")
            entries = list(index.state.get("events", ()))
        except Exception:
            return ()
        selected: list[tuple[str, str]] = []
        for entry in entries:
            if isinstance(entry, dict):
                entry_project = entry.get("project_id")
                entry_event = entry.get("event_id")
            elif isinstance(entry, str) and ":" in entry:
                # Legacy string index: project ids may contain colons, so split from the right.
                entry_project, entry_event = entry.rsplit(":", 1)
            else:
                continue
            if not isinstance(entry_event, str):
                continue
            if project_id is not None and entry_project != project_id:
                continue
            selected.append((str(entry_project or ""), entry_event))
        events: list[ControllerEvent] = []
        for _project, event_id in selected[-limit:]:
            try:
                events.append(self.get_event(event_id))
            except Exception:
                continue
        return tuple(reversed(events))

    def _append_index(self, event: ControllerEvent) -> None:
        entry = {"project_id": event.project_id or "global", "event_id": event.event_id}
        try:
            current = self._state.get("events:index")
            entries = list(current.state.get("events", ()))
            expected = current.version
        except Exception:
            entries = []
            expected = 0
        entries.append(entry)
        state = {"schema_version": 2, "events": entries}
        if expected == 0:
            try:
                self._state.create("events:index", state, "runtime")
                return
            except Exception:
                current = self._state.get("events:index")
        self._state.compare_and_swap("events:index", current.version, state, "runtime")


def new_event_id() -> str:
    return f"evt-{uuid.uuid4().hex[:12]}"
