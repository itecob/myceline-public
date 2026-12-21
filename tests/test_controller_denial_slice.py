from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from myceline.gate import Gate
from myceline.journal import Journal, JournalCorrupt
from myceline.policy import PolicyEngine
from myceline.registry import Registry
from myceline.types import MalformedProposal, Proposal


@pytest.fixture
def journal(tmp_path) -> Journal:
    return Journal(tmp_path / "journal")


@pytest.fixture
def gate(journal: Journal, no_op_executor: Callable) -> Gate:
    registry = Registry()
    policy = PolicyEngine(registry)
    return Gate(policy=policy, journal=journal, executor=no_op_executor)


def test_legacy_dispatch_allow_is_fail_closed_and_journaled(
    gate: Gate,
    allow_fixture: dict,
    journal: Journal,
    executor_calls: list[Proposal],
) -> None:
    decision = gate.dispatch(allow_fixture)

    assert decision.verdict == "DENY"
    assert "legacy Gate.dispatch is disabled" in decision.reason
    assert executor_calls == []
    assert journal.validate() is True

    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["verdict"] == "DENY"


def test_policy_directory_is_denied_and_not_executed(
    gate: Gate,
    deny_fixture: dict,
    journal: Journal,
    executor_calls: list[Proposal],
) -> None:
    decision = gate.dispatch(deny_fixture)

    assert decision.verdict == "DENY"
    assert executor_calls == []
    assert journal.validate() is True

    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["verdict"] == "DENY"


def test_unknown_capability_is_denied(
    gate: Gate,
    allow_fixture: dict,
    journal: Journal,
    executor_calls: list[Proposal],
) -> None:
    allow_fixture["capability"] = "fs.delete"
    decision = gate.dispatch(allow_fixture)

    assert decision.verdict == "DENY"
    assert executor_calls == []
    assert journal.validate() is True


def test_malformed_proposal_is_rejected_before_policy(
    gate: Gate,
    malformed_fixture: dict,
    journal: Journal,
    executor_calls: list[Proposal],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_called = False

    def fail_if_called(_proposal: Proposal) -> None:
        nonlocal policy_called
        policy_called = True
        raise AssertionError("policy must not be called for malformed proposals")

    monkeypatch.setattr(gate._policy, "decide", fail_if_called)

    with pytest.raises(MalformedProposal):
        gate.dispatch(malformed_fixture)

    assert policy_called is False
    assert executor_calls == []
    assert journal.validate() is True
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["proposal_id"] == "prop-003"
    assert records[0]["verdict"] == "DENY"


def test_preconstructed_invalid_proposal_is_rejected_before_policy(
    gate: Gate,
    journal: Journal,
    executor_calls: list[Proposal],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_called = False

    def fail_if_called(_proposal: Proposal) -> None:
        nonlocal policy_called
        policy_called = True
        raise AssertionError("policy must not be called for malformed proposals")

    monkeypatch.setattr(gate._policy, "decide", fail_if_called)
    invalid = object.__new__(Proposal)
    object.__setattr__(invalid, "proposal_id", "prop-invalid")
    object.__setattr__(invalid, "run_id", "run-001")
    object.__setattr__(invalid, "principal", "human")
    object.__setattr__(invalid, "capability", "fs.read")
    object.__setattr__(invalid, "resource", "/workspace/input.txt")
    object.__setattr__(invalid, "arguments", [])

    with pytest.raises(MalformedProposal):
        gate.dispatch(invalid)

    assert policy_called is False
    assert executor_calls == []
    assert journal.validate() is True
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["proposal_id"] == "prop-invalid"
    assert records[0]["verdict"] == "DENY"


def test_path_traversal_is_denied(
    gate: Gate,
    allow_fixture: dict,
    executor_calls: list[Proposal],
) -> None:
    allow_fixture["resource"] = "/workspace/../../outside"
    decision = gate.dispatch(allow_fixture)

    assert decision.verdict == "DENY"
    assert executor_calls == []


def test_decision_journal_chain_validates(
    gate: Gate,
    allow_fixture: dict,
    deny_fixture: dict,
    journal: Journal,
) -> None:
    gate.dispatch(allow_fixture)
    gate.dispatch(deny_fixture)

    assert journal.validate() is True


def test_tampered_decision_journal_is_detected(
    gate: Gate,
    allow_fixture: dict,
    deny_fixture: dict,
    journal: Journal,
) -> None:
    gate.dispatch(allow_fixture)
    gate.dispatch(deny_fixture)

    for path in sorted(journal.segment_dir.glob("journal-*.jsonl")):
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            parsed = json.loads(line)
            if parsed["record_type"] != "DECISION_RECORDED":
                continue
            parsed["reason"] = "tampered"
            lines[index] = json.dumps(parsed, separators=(",", ":"))
            path.write_text("\n".join(lines) + "\n")
            break
        else:
            continue
        break

    assert journal.validate() is False


def test_extra_field_tampering_is_detected(
    gate: Gate,
    allow_fixture: dict,
    journal: Journal,
) -> None:
    gate.dispatch(allow_fixture)
    for path in sorted(journal.segment_dir.glob("journal-*.jsonl")):
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            parsed = json.loads(line)
            if parsed["record_type"] != "DECISION_RECORDED":
                continue
            parsed["unexpected"] = True
            lines[index] = json.dumps(parsed, separators=(",", ":"))
            path.write_text("\n".join(lines) + "\n")
            break
        else:
            continue
        break

    assert journal.validate() is False


def test_append_fails_closed_when_history_is_corrupt(
    gate: Gate,
    allow_fixture: dict,
    deny_fixture: dict,
    journal: Journal,
) -> None:
    gate.dispatch(allow_fixture)
    for path in sorted(journal.segment_dir.glob("journal-*.jsonl")):
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            parsed = json.loads(line)
            if parsed["record_type"] != "DECISION_RECORDED":
                continue
            parsed["reason"] = "tampered"
            lines[index] = json.dumps(parsed, separators=(",", ":"))
            path.write_text("\n".join(lines) + "\n")
            break
        else:
            continue
        break

    with pytest.raises(JournalCorrupt):
        gate.dispatch(deny_fixture)


def test_malformed_cyclic_payload_is_journaled(
    gate: Gate,
    journal: Journal,
    executor_calls: list[Proposal],
) -> None:
    cyclic: dict = {
        "proposal_id": "cyclic",
        "run_id": "run-cyclic",
        "principal": "human",
        "capability": "fs.read",
        "resource": "/workspace/input.txt",
    }
    cyclic["arguments"] = cyclic

    with pytest.raises(MalformedProposal):
        gate.dispatch(cyclic)

    assert executor_calls == []
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["proposal_id"] == "cyclic"
    assert records[0]["verdict"] == "DENY"


def test_mutated_preconstructed_proposal_arguments_are_rejected(
    gate: Gate,
    journal: Journal,
    executor_calls: list[Proposal],
) -> None:
    proposal = Proposal(
        proposal_id="mutated",
        run_id="run-001",
        principal="human",
        capability="fs.read",
        resource="/workspace/input.txt",
        arguments={},
    )
    proposal.arguments["bad"] = {1, 2, 3}

    with pytest.raises(MalformedProposal):
        gate.dispatch(proposal)

    assert executor_calls == []
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["proposal_id"] == "mutated"
    assert records[0]["verdict"] == "DENY"


def test_surrogate_in_malformed_identifier_is_journaled_safely(
    gate: Gate,
    journal: Journal,
    executor_calls: list[Proposal],
) -> None:
    malformed = {
        "proposal_id": "surrogate",
        "run_id": "\ud800",
        "principal": "human",
        "capability": "fs.read",
        "resource": "/workspace/input.txt",
        "arguments": {},
    }

    with pytest.raises(MalformedProposal):
        gate.dispatch(malformed)

    assert executor_calls == []
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["run_id"] == "unknown-run"
    assert journal.validate() is True


def test_surrogate_in_arguments_is_rejected_before_policy(
    gate: Gate,
    journal: Journal,
    executor_calls: list[Proposal],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_called = False

    def fail_if_called(_proposal: Proposal) -> None:
        nonlocal policy_called
        policy_called = True
        raise AssertionError("policy must not be called")

    monkeypatch.setattr(gate._policy, "decide", fail_if_called)
    malformed = {
        "proposal_id": "surrogate-args",
        "run_id": "run-001",
        "principal": "human",
        "capability": "fs.read",
        "resource": "/workspace/input.txt",
        "arguments": {"bad": "\ud800"},
    }

    with pytest.raises(MalformedProposal):
        gate.dispatch(malformed)

    assert policy_called is False
    assert executor_calls == []
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    assert records[0]["proposal_id"] == "surrogate-args"
