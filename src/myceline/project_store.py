"""Durable project, session, and permission state for the native runtime."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .journal import Journal
from .policy import Grant
from .state_store import StateConflict, StateStore

_PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
_REQUIRED_QUESTIONS = ("objective", "acceptance")


class ProjectNotFound(LookupError):
    """No project matched an explicit selection."""


class AmbiguousProjectSelection(ValueError):
    """More than one project matched an explicit selection."""


class ProjectStateError(ValueError):
    """A requested durable state transition is invalid."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Clarification:
    question_id: str
    question: str
    answer: str | None = None
    answered_at_utc: str | None = None


@dataclass(frozen=True)
class RequirementsContract:
    objective: str = ""
    non_goals: tuple[str, ...] = ()
    acceptance_criteria: tuple[str, ...] = ()
    clarifications: tuple[Clarification, ...] = ()
    status: str = "draft"
    accepted_at_utc: str | None = None

    @property
    def accepted(self) -> bool:
        return self.status == "accepted"

    def missing_required_answers(self) -> tuple[str, ...]:
        return tuple(
            item.question_id
            for item in self.clarifications
            if item.question_id in _REQUIRED_QUESTIONS and not (item.answer or "").strip()
        )


@dataclass(frozen=True)
class WorkItem:
    item_id: str
    title: str
    status: str = "proposed"
    acceptance_criteria: tuple[str, ...] = ()


@dataclass(frozen=True)
class SessionSummary:
    session_id: str
    created_at_utc: str
    last_seen_at_utc: str
    closed_at_utc: str | None = None


@dataclass(frozen=True)
class ProjectRecord:
    project_id: str
    title: str
    created_at_utc: str
    updated_at_utc: str
    version: int
    requirements: RequirementsContract = field(default_factory=RequirementsContract)
    conversation: tuple[dict[str, Any], ...] = ()
    work_items: tuple[WorkItem, ...] = ()
    current_work_item_id: str | None = None
    grants: tuple[Grant, ...] = ()
    grant_scopes: dict[str, str] = field(default_factory=dict)
    risk_threshold: int = 2
    always_human: tuple[str, ...] = ()
    sessions: tuple[SessionSummary, ...] = ()

    @classmethod
    def from_state(cls, state: dict[str, Any], *, version: int) -> "ProjectRecord":
        requirements_data = state.get("requirements", {})
        clarifications = tuple(
            Clarification(
                question_id=item["question_id"],
                question=item["question"],
                answer=item.get("answer"),
                answered_at_utc=item.get("answered_at_utc"),
            )
            for item in requirements_data.get("clarifications", ())
        )
        requirements = RequirementsContract(
            objective=requirements_data.get("objective", ""),
            non_goals=tuple(requirements_data.get("non_goals", ())),
            acceptance_criteria=tuple(requirements_data.get("acceptance_criteria", ())),
            clarifications=clarifications,
            status=requirements_data.get("status", "draft"),
            accepted_at_utc=requirements_data.get("accepted_at_utc"),
        )
        work_items = tuple(
            WorkItem(
                item_id=item["item_id"],
                title=item["title"],
                status=item.get("status", "proposed"),
                acceptance_criteria=tuple(item.get("acceptance_criteria", ())),
            )
            for item in state.get("work_items", ())
        )
        grants = tuple(_grant_from_payload(item) for item in state.get("grants", ()))
        sessions = tuple(
            SessionSummary(
                session_id=item["session_id"],
                created_at_utc=item["created_at_utc"],
                last_seen_at_utc=item["last_seen_at_utc"],
                closed_at_utc=item.get("closed_at_utc"),
            )
            for item in state.get("sessions", ())
        )
        return cls(
            project_id=state["project_id"],
            title=state["title"],
            created_at_utc=state["created_at_utc"],
            updated_at_utc=state["updated_at_utc"],
            version=version,
            requirements=requirements,
            conversation=tuple(state.get("conversation", ())),
            work_items=work_items,
            current_work_item_id=state.get("current_work_item_id"),
            grants=grants,
            grant_scopes=dict(state.get("grant_scopes", {})),
            risk_threshold=int(state.get("risk_threshold", 2)),
            always_human=tuple(state.get("always_human", ())),
            sessions=sessions,
        )

    def to_state(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "project_id": self.project_id,
            "title": self.title,
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": self.updated_at_utc,
            "requirements": {
                "objective": self.requirements.objective,
                "non_goals": list(self.requirements.non_goals),
                "acceptance_criteria": list(self.requirements.acceptance_criteria),
                "clarifications": [
                    {
                        "question_id": item.question_id,
                        "question": item.question,
                        "answer": item.answer,
                        "answered_at_utc": item.answered_at_utc,
                    }
                    for item in self.requirements.clarifications
                ],
                "status": self.requirements.status,
                "accepted_at_utc": self.requirements.accepted_at_utc,
            },
            "conversation": list(self.conversation),
            "work_items": [
                {
                    "item_id": item.item_id,
                    "title": item.title,
                    "status": item.status,
                    "acceptance_criteria": list(item.acceptance_criteria),
                }
                for item in self.work_items
            ],
            "current_work_item_id": self.current_work_item_id,
            "grants": [_grant_payload(item) for item in self.grants],
            "grant_scopes": dict(self.grant_scopes),
            "risk_threshold": self.risk_threshold,
            "always_human": list(self.always_human),
            "sessions": [
                {
                    "session_id": item.session_id,
                    "created_at_utc": item.created_at_utc,
                    "last_seen_at_utc": item.last_seen_at_utc,
                    "closed_at_utc": item.closed_at_utc,
                }
                for item in self.sessions
            ],
        }


def _grant_payload(grant: Grant) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "grant_id": grant.grant_id,
        "principal": grant.principal,
        "verdict": grant.verdict,
        "namespace": grant.namespace,
        "issued_by": grant.issued_by,
        "issued_at": grant.issued_at,
    }
    for name in ("resource_pattern", "destination", "duration_type", "expires_at", "condition_type"):
        value = getattr(grant, name)
        if value is not None:
            payload[name] = value
    if grant.condition_value is not None:
        payload["condition_value"] = grant.condition_value
    if grant.references:
        payload["references"] = list(grant.references)
    if grant.limits:
        payload["limits"] = [[key, value] for key, value in grant.limits]
    for name in ("four_eyes", "notify", "step_up_auth"):
        if getattr(grant, name):
            payload[name] = True
    return payload


def _grant_from_payload(payload: dict[str, Any]) -> Grant:
    limits = tuple((str(key), value) for key, value in payload.get("limits", ()))
    return Grant(
        grant_id=str(payload["grant_id"]),
        principal=str(payload["principal"]),
        verdict=str(payload["verdict"]),
        namespace=str(payload["namespace"]),
        resource_pattern=payload.get("resource_pattern"),
        destination=payload.get("destination"),
        duration_type=payload.get("duration_type"),
        expires_at=payload.get("expires_at"),
        condition_type=payload.get("condition_type"),
        condition_value=payload.get("condition_value"),
        references=tuple(payload.get("references", ())),
        issued_by=str(payload.get("issued_by", "human")),
        issued_at=str(payload.get("issued_at", "2026-12-15T00:00:00Z")),
        limits=limits,
        four_eyes=bool(payload.get("four_eyes", False)),
        notify=bool(payload.get("notify", False)),
        step_up_auth=bool(payload.get("step_up_auth", False)),
    )


class ProjectStore:
    """Durable project state backed by the controller StateStore."""

    def __init__(self, root: Path | str, journal: Journal) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._state = StateStore(
            self.root / "project-state.sqlite3",
            journal,
            authorize_write=lambda principal, _object_id: principal == "runtime",
        )

    def close(self) -> None:
        self._state.close()

    def create_project(self, project_id: str, title: str) -> ProjectRecord:
        if not isinstance(project_id, str) or _PROJECT_ID_RE.fullmatch(project_id) is None:
            raise ProjectStateError("project_id must be lowercase alphanumeric with . : - or _")
        if not isinstance(title, str) or not title.strip():
            raise ProjectStateError("title must be a non-empty string")
        now = _utc_now()
        clarifications = (
            Clarification("objective", "What objective must this project accomplish?"),
            Clarification("constraints", "What constraints or non-goals apply? (optional)"),
            Clarification("acceptance", "How will you accept the completed work?"),
        )
        record = ProjectRecord(
            project_id=project_id,
            title=title.strip(),
            created_at_utc=now,
            updated_at_utc=now,
            version=1,
            requirements=RequirementsContract(clarifications=clarifications),
        )
        try:
            self._state.create(f"project:{project_id}", record.to_state(), "runtime")
        except Exception as error:
            raise ProjectStateError(f"project could not be created: {error}") from error
        self._append_index(project_id)
        return record

    def list_projects(self) -> tuple[ProjectRecord, ...]:
        try:
            index = self._state.get("projects:index")
        except Exception:
            return ()
        records: list[ProjectRecord] = []
        for project_id in index.state.get("project_ids", ()):
            try:
                records.append(self.get(project_id))
            except ProjectNotFound:
                continue
        return tuple(sorted(records, key=lambda item: item.created_at_utc))

    def resolve(self, query: str) -> ProjectRecord:
        if not isinstance(query, str) or not query.strip():
            raise ProjectNotFound("project selection must be a non-empty identifier")
        wanted = query.strip().lower()
        projects = self.list_projects()
        exact = [item for item in projects if item.project_id == wanted]
        if exact:
            return exact[0]
        prefixes = [item for item in projects if item.project_id.startswith(wanted)]
        if not prefixes:
            raise ProjectNotFound(f"no project matches {wanted!r}")
        if len(prefixes) > 1:
            choices = ", ".join(item.project_id for item in prefixes)
            raise AmbiguousProjectSelection(f"project selection {wanted!r} matches: {choices}")
        return prefixes[0]

    def get(self, project_id: str) -> ProjectRecord:
        try:
            record = self._state.get(f"project:{project_id}")
        except Exception as error:
            raise ProjectNotFound(f"project not found: {project_id}") from error
        return ProjectRecord.from_state(record.state, version=record.version)

    def save(self, record: ProjectRecord) -> ProjectRecord:
        updated = ProjectRecord(
            project_id=record.project_id,
            title=record.title,
            created_at_utc=record.created_at_utc,
            updated_at_utc=_utc_now(),
            version=record.version,
            requirements=record.requirements,
            conversation=record.conversation,
            work_items=record.work_items,
            current_work_item_id=record.current_work_item_id,
            grants=record.grants,
            grant_scopes=dict(record.grant_scopes),
            risk_threshold=record.risk_threshold,
            always_human=record.always_human,
            sessions=record.sessions,
        )
        try:
            saved = self._state.compare_and_swap(
                f"project:{record.project_id}", record.version, updated.to_state(), "runtime"
            )
        except StateConflict as error:
            raise ProjectStateError(f"project state changed concurrently: {error}") from error
        return ProjectRecord.from_state(saved.state, version=saved.version)

    def _append_index(self, project_id: str) -> None:
        try:
            current = self._state.get("projects:index")
            ids = list(current.state.get("project_ids", ()))
            expected = current.version
        except Exception:
            ids = []
            expected = 0
        if project_id not in ids:
            ids.append(project_id)
        state = {"schema_version": 1, "project_ids": sorted(ids)}
        if expected == 0:
            try:
                self._state.create("projects:index", state, "runtime")
            except Exception:
                current = self._state.get("projects:index")
                self._state.compare_and_swap(
                    "projects:index", current.version, state, "runtime"
                )
        else:
            self._state.compare_and_swap("projects:index", expected, state, "runtime")


def clarification_questions() -> tuple[Clarification, ...]:
    return (
        Clarification("objective", "What objective must this project accomplish?"),
        Clarification("constraints", "What constraints or non-goals apply? (optional)"),
        Clarification("acceptance", "How will you accept the completed work?"),
    )
