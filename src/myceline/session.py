"""Native conversational session over durable project state."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from .project_store import (
    Clarification,
    ProjectRecord,
    ProjectStateError,
    ProjectStore,
    SessionSummary,
    clarification_questions,
)


class SessionStateError(ValueError):
    """A native session transition is invalid."""


@dataclass(frozen=True)
class SessionResponse:
    reply: str
    pending_question_id: str | None
    requirements_status: str
    proposed_contract: str | None


class NativeSession:
    """Multi-turn clarification and continuation for one durable project."""

    def __init__(self, store: ProjectStore, project: ProjectRecord, *, resume_session_id: str | None = None) -> None:
        self.store = store
        self.project = project
        self.closed = False
        now = _now()
        if resume_session_id is not None:
            matching = [item for item in project.sessions if item.session_id == resume_session_id]
            if not matching:
                raise SessionStateError(f"session not found: {resume_session_id}")
            self.session_id = resume_session_id
            others = [item for item in project.sessions if item.session_id != resume_session_id]
            self.previous_session_id = others[-1].session_id if others else None
            self.resumed = True
            self._touch_session(now)
        else:
            self.session_id = f"session-{uuid.uuid4().hex[:12]}"
            self.resumed = False
            self.previous_session_id = project.sessions[-1].session_id if project.sessions else None
            sessions = list(project.sessions)
            sessions.append(
                SessionSummary(
                    session_id=self.session_id,
                    created_at_utc=now,
                    last_seen_at_utc=now,
                    closed_at_utc=None,
                )
            )
            self.project = self.store.save(
                _replace(project, sessions=tuple(sessions), conversation=project.conversation)
            )
        self._append_turn("system", self._startup_message(), controlled=False)

    def _startup_message(self) -> str:
        mode = "resumed" if self.resumed else "new"
        status = "accepted" if self.project.requirements.accepted else "clarification"
        pending = self._pending_question()
        pending_text = pending.question if pending else "none"
        return (
            f"Native session {self.session_id} ({mode}) for project {self.project.project_id}. "
            f"Requirements status: {status}. Pending clarification: {pending_text}. "
            f"Previous session/checkpoint: {self.previous_session_id or '(none)'}. "
            "Wave 4.1 uses deterministic native clarification; no model inference is performed."
        )

    def _ensure_open(self) -> None:
        if self.closed:
            raise SessionStateError("session is closed; open or resume a session before continuing")

    def _append_turn(self, role: str, content: str, *, controlled: bool) -> None:
        turn = {
            "turn_id": f"turn-{uuid.uuid4().hex[:12]}",
            "session_id": self.session_id,
            "role": role,
            "content": content,
            "created_at_utc": _now(),
            "controlled": controlled,
        }
        conversation = tuple(self.project.conversation) + (turn,)
        self.project = self.store.save(_replace(self.project, conversation=conversation))
        self._touch_session(_now())

    def _touch_session(self, timestamp: str) -> None:
        sessions = []
        for item in self.project.sessions:
            if item.session_id == self.session_id:
                sessions.append(
                    SessionSummary(
                        session_id=item.session_id,
                        created_at_utc=item.created_at_utc,
                        last_seen_at_utc=timestamp,
                        closed_at_utc=None if self.resumed else item.closed_at_utc,
                    )
                )
            else:
                sessions.append(item)
        self.project = self.store.save(_replace(self.project, sessions=tuple(sessions)))

    def say(self, text: str, *, controlled: bool = False) -> SessionResponse:
        self._ensure_open()
        if not isinstance(text, str) or not text.strip():
            raise SessionStateError("message must be a non-empty string")
        self._append_turn("user", text.strip(), controlled=controlled)
        if self.project.requirements.accepted:
            reply = (
                "Requirements are accepted. Current work state is durable; "
                "controller events are available in the activity panel."
            )
            pending = None
            proposal = None
        else:
            pending = self._pending_question()
            if pending is not None and pending.question_id == "objective" and not self.project.requirements.objective:
                updated = self._answer("objective", text.strip())
                pending = self._pending_question()
                reply = f"Objective recorded. {pending.question}" if pending else "Objective recorded."
                proposal = self._contract_summary(updated)
            elif pending is not None:
                updated = self._answer(pending.question_id, text.strip())
                next_pending = self._pending_question()
                reply = f"Answer recorded. {next_pending.question}" if next_pending else "All required answers are recorded."
                proposal = self._contract_summary(updated)
                pending = next_pending
            else:
                reply = "All required answers are recorded. Review and accept the requirements contract."
                proposal = self._contract_summary(self.project)
        self._append_turn("system", reply, controlled=False)
        return SessionResponse(
            reply=reply,
            pending_question_id=pending.question_id if pending else None,
            requirements_status="accepted" if self.project.requirements.accepted else "clarification",
            proposed_contract=proposal,
        )

    def answer(self, question_id: str, answer: str) -> SessionResponse:
        self._ensure_open()
        if self.project.requirements.accepted:
            raise SessionStateError(
                "accepted requirements are immutable in Wave 4.1; explicit amendment is not implemented"
            )
        if not isinstance(answer, str) or not answer.strip():
            raise SessionStateError("answer must be a non-empty string")
        project = self._answer(question_id, answer.strip())
        self._append_turn("user", answer.strip(), controlled=False)
        pending = self._pending_question()
        reply = f"Answer recorded. {pending.question}" if pending else "All required answers are recorded."
        self._append_turn("system", reply, controlled=False)
        return SessionResponse(
            reply=reply,
            pending_question_id=pending.question_id if pending else None,
            requirements_status="accepted" if project.requirements.accepted else "clarification",
            proposed_contract=self._contract_summary(project),
        )

    def _answer(self, question_id: str, answer: str) -> ProjectRecord:
        requirements = self.project.requirements
        questions = {item.question_id: item for item in requirements.clarifications}
        if question_id not in questions:
            raise SessionStateError(f"unknown clarification: {question_id}")
        if question_id not in {"objective", "constraints", "acceptance"}:
            raise SessionStateError(f"clarification is not editable: {question_id}")
        clarifications = []
        for item in requirements.clarifications:
            if item.question_id == question_id:
                clarifications.append(
                    Clarification(
                        question_id=item.question_id,
                        question=item.question,
                        answer=answer,
                        answered_at_utc=_now(),
                    )
                )
            else:
                clarifications.append(item)
        if question_id == "objective":
            objective = answer
            acceptance = requirements.acceptance_criteria
            non_goals = requirements.non_goals
        elif question_id == "acceptance":
            objective = requirements.objective
            acceptance = (answer,)
            non_goals = requirements.non_goals
        elif question_id == "constraints":
            objective = requirements.objective
            acceptance = requirements.acceptance_criteria
            non_goals = tuple(item.strip() for item in answer.split(";") if item.strip())
        else:  # pragma: no cover - guarded above
            raise SessionStateError("unreachable clarification")
        updated = _replace(
            self.project,
            requirements=_replace(
                requirements,
                objective=objective,
                acceptance_criteria=acceptance,
                non_goals=non_goals,
                clarifications=tuple(clarifications),
            ),
        )
        self.project = self.store.save(updated)
        return self.project

    def accept_requirements(self) -> ProjectRecord:
        self._ensure_open()
        requirements = self.project.requirements
        missing = requirements.missing_required_answers()
        if missing:
            raise SessionStateError(f"required clarifications remain: {', '.join(missing)}")
        if requirements.accepted:
            return self.project
        updated = _replace(
            self.project,
            requirements=_replace(
                requirements,
                status="accepted",
                accepted_at_utc=_now(),
            ),
        )
        self.project = self.store.save(updated)
        self._append_turn(
            "system",
            "Requirements contract accepted and durably recorded.",
            controlled=False,
        )
        return self.project

    def close(self) -> None:
        sessions = []
        now = _now()
        for item in self.project.sessions:
            if item.session_id == self.session_id:
                sessions.append(
                    SessionSummary(
                        session_id=item.session_id,
                        created_at_utc=item.created_at_utc,
                        last_seen_at_utc=now,
                        closed_at_utc=now,
                    )
                )
            else:
                sessions.append(item)
        self.project = self.store.save(_replace(self.project, sessions=tuple(sessions)))
        self.closed = True

    def _pending_question(self) -> Clarification | None:
        required = {"objective", "acceptance"}
        for item in self.project.requirements.clarifications:
            if item.question_id in required and not (item.answer or "").strip():
                return item
        return None

    def _contract_summary(self, project: ProjectRecord) -> str | None:
        missing = project.requirements.missing_required_answers()
        if missing:
            return None
        lines = [
            "Requirements contract proposal:",
            f"  Objective: {project.requirements.objective}",
        ]
        if project.requirements.acceptance_criteria:
            lines.append("  Acceptance criteria:")
            lines.extend(f"    - {item}" for item in project.requirements.acceptance_criteria)
        if project.requirements.non_goals:
            lines.append("  Non-goals:")
            lines.extend(f"    - {item}" for item in project.requirements.non_goals)
        lines.append("  Status: draft — human acceptance required")
        return "\n".join(lines)


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _replace(record: ProjectRecord, **changes: Any) -> ProjectRecord:
    from dataclasses import replace

    return replace(record, **changes)
