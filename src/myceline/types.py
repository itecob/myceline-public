"""Core data types for the Myceline controller kernel."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal


Verdict = Literal["ALLOW", "DENY"]


class MalformedProposal(ValueError):
    """Raised when a proposal does not match the closed proposal schema."""


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    run_id: str
    principal: str
    capability: str
    resource: str
    arguments: dict[str, Any]

    def __post_init__(self) -> None:
        self.validate()

    def _validate_fields(self) -> None:
        for field in ("proposal_id", "run_id", "principal", "capability", "resource"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value:
                raise MalformedProposal(f"{field} must be a non-empty string")
            self._validate_utf8(field, value)
        if not isinstance(self.arguments, dict):
            raise MalformedProposal("arguments must be an object")

    @classmethod
    def from_dict(cls, value: object) -> "Proposal":
        if not isinstance(value, dict):
            raise MalformedProposal("proposal must be a JSON object")

        required = {
            "proposal_id",
            "run_id",
            "principal",
            "capability",
            "resource",
            "arguments",
        }
        missing = sorted(required - value.keys())
        extra = sorted(value.keys() - required)
        if missing:
            raise MalformedProposal(f"missing fields: {missing}")
        if extra:
            raise MalformedProposal(f"unknown fields: {extra}")

        return cls(
            proposal_id=value["proposal_id"],
            run_id=value["run_id"],
            principal=value["principal"],
            capability=value["capability"],
            resource=value["resource"],
            arguments=value["arguments"],
        )

    def validate(self) -> None:
        self._validate_fields()
        try:
            payload = json.dumps(
                self.arguments,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            payload.encode("utf-8")
        except (UnicodeEncodeError, TypeError, ValueError, RecursionError) as error:
            raise MalformedProposal("arguments must be UTF-8 JSON-serializable") from error

    @staticmethod
    def _validate_utf8(field: str, value: str) -> None:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise MalformedProposal(f"{field} must be valid UTF-8") from error


@dataclass(frozen=True)
class Decision:
    proposal_id: str
    run_id: str
    verdict: Verdict
    reason: str
    envelope_hash: str


@dataclass(frozen=True)
class JournalValidation:
    valid: bool
    first_bad_index: int | None = None
    reason: str | None = None
    last_hash: str | None = None
