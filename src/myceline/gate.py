"""Minimal gate for the WO-001 authority-boundary slice."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

from .journal import Journal
from .policy import PolicyEngine
from .types import Decision, MalformedProposal, Proposal


class Gate:
    def __init__(
        self,
        policy: PolicyEngine,
        journal: Journal,
        executor: Callable[[Proposal], Any],
    ) -> None:
        self._policy = policy
        self._journal = journal
        self._executor = executor

    def dispatch(self, proposal: Proposal | dict[str, Any]) -> Decision:
        try:
            proposal = self._coerce_proposal(proposal)
        except MalformedProposal as error:
            self._journal.append(self._malformed_rejection(proposal, error))
            raise

        decision = self._policy.decide(proposal)
        self._journal.append(
            {
                "proposal_id": decision.proposal_id,
                "run_id": decision.run_id,
                "verdict": decision.verdict,
                "reason": decision.reason,
                "envelope_hash": decision.envelope_hash,
            }
        )

        if decision.verdict == "ALLOW":
            self._executor(proposal)

        return decision

    @staticmethod
    def _coerce_proposal(value: Proposal | dict[str, Any]) -> Proposal:
        if isinstance(value, Proposal):
            value.validate()
            return value
        return Proposal.from_dict(value)

    @staticmethod
    def _malformed_rejection(value: object, error: Exception) -> dict[str, str]:
        raw = Gate._raw_rejection_value(value)
        proposal_id = Gate._safe_identifier(raw.get("proposal_id"), "malformed-proposal")
        run_id = Gate._safe_identifier(raw.get("run_id"), "unknown-run")
        payload = Gate._safe_payload(raw)
        return {
            "proposal_id": proposal_id,
            "run_id": run_id,
            "verdict": "DENY",
            "reason": Gate._safe_text(f"malformed proposal: {error}"),
            "envelope_hash": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        }

    @staticmethod
    def _raw_rejection_value(value: object) -> dict[str, Any]:
        if isinstance(value, dict):
            return value
        if isinstance(value, Proposal):
            return {
                "proposal_id": value.proposal_id,
                "run_id": value.run_id,
                "principal": value.principal,
                "capability": value.capability,
                "resource": value.resource,
                "arguments": value.arguments,
            }
        return {}

    @staticmethod
    def _safe_payload(raw: dict[str, Any]) -> str:
        try:
            return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str) + "\n"
        except (TypeError, ValueError, RecursionError):
            return Gate._safe_text(repr(raw)) + "\n"

    @staticmethod
    def _safe_identifier(value: object, fallback: str) -> str:
        if not isinstance(value, str) or not value:
            return fallback
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return fallback
        return value

    @staticmethod
    def _safe_text(value: object) -> str:
        text = value if isinstance(value, str) else str(value)
        return text.encode("utf-8", errors="backslashreplace").decode("utf-8")
