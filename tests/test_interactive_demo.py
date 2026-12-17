from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from myceline.interactive_demo import InteractiveDemoSession
from myceline.state_store import StateNotFound


def _session(tmp_path: Path) -> InteractiveDemoSession:
    return InteractiveDemoSession(tmp_path / "workspace")


def _state_version(session: InteractiveDemoSession, run_id: str) -> int | None:
    try:
        return session._state_store.get(run_id).version
    except StateNotFound:
        return None


def test_interactive_demo_permission_update_changes_real_boundary(tmp_path: Path) -> None:
    session = _session(tmp_path)
    resource = "/workspace/default-deny.txt"
    blocked = session.handle("propose write /workspace/default-deny.txt denied-by-default")
    assert "outcome:   BLOCKED [policy_denied]" in blocked
    assert "executor:  0 call(s)" in blocked
    assert "after_sha256=absent" in blocked
    assert _state_version(session, "demo-run-001") == 1
    assert session.executor_call_count() == 0

    session.handle("set allow fs.write /workspace/default-deny.txt")
    allowed = session.handle("propose write /workspace/default-deny.txt hello from Myceline")
    assert "outcome:   DISPATCHED [none]" in allowed
    assert "executor:  1 call(s)" in allowed
    target = tmp_path / "workspace" / "files" / "demo.txt"
    assert (tmp_path / "workspace" / "files" / "default-deny.txt").read_text(encoding="utf-8") == "hello from Myceline"
    assert _state_version(session, "demo-run-002") == 2
    assert "evidence:  recorded; total 1 record(s)" in allowed

    session.handle("clear-permissions")
    session.handle("set deny fs.write /workspace/default-deny.txt")
    denied = session.handle("propose write /workspace/default-deny.txt should-not-write")
    assert "outcome:   BLOCKED [policy_denied]" in denied
    assert "executor:  1 call(s)" in denied
    assert (tmp_path / "workspace" / "files" / "default-deny.txt").read_text(encoding="utf-8") == "hello from Myceline"
    assert _state_version(session, "demo-run-003") == 1


def test_interactive_demo_preserves_opaque_content_and_records_evidence(tmp_path: Path) -> None:
    session = _session(tmp_path)
    content = "a//b %252e prefix/./suffix ｓｅｃｒｅｔ\n\tend\\path"
    session.handle("set allow fs.write /workspace/opaque.txt")
    output = session.handle("propose-json " + json.dumps({
        "capability": "fs.write", "resource": "/workspace/opaque.txt", "arguments": {"content": content},
    }))
    assert "outcome:   DISPATCHED" in output
    assert "evidence:  recorded; total 1 record(s)" in output
    assert len(session.evidence_records()) == 1
    record = session.evidence_records()[0]
    assert record.claim["content_sha256"] is not None
    assert record.taint == "trusted"
    assert record.source.actor == "executor"
    assert session._evidence_store.query("demo.execution").value == "SUPPORTED"
    written = tmp_path / "workspace" / "files" / "opaque.txt"
    assert written.read_text(encoding="utf-8") == content


def test_interactive_demo_evidence_query_surfaces_conflicting_content(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/conflict.txt")
    first = session.handle("propose write /workspace/conflict.txt first")
    second = session.handle("propose write /workspace/conflict.txt second")
    assert "DISPATCHED" in first and "DISPATCHED" in second
    assert len(session.evidence_records()) == 2
    query = session.handle("evidence-query demo.execution")
    assert "CONFLICTING" in query


def test_interactive_demo_park_and_exact_approval_dispatch_once(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.delete /workspace/demo.txt")
    parked = session.handle("propose delete /workspace/demo.txt")
    assert "outcome:   PARKED [policy_parked]" in parked
    assert "executor:  0 call(s)" in parked
    assert session.pending_prompt == "Approve exact parked envelope"
    approved = session.answer_prompt("y")
    assert "HUMAN APPROVAL ATTEMPT — exact envelope" in approved
    assert "outcome:   DISPATCHED [none]" in approved
    assert session.executor_call_count() == 1
    assert _state_version(session, "demo-run-001") == 2


def test_interactive_demo_floor_overrides_human_approval_attempt(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.delete /workspace/**")
    protected_path = tmp_path / "workspace" / "files" / ".myceline" / "policy" / "floor.json"
    original = protected_path.read_text(encoding="utf-8")
    protected = session.handle("propose delete /workspace/.myceline/policy/floor.json")
    assert "outcome:   BLOCKED [policy_files_not_model_writable]" in protected
    assert "executor:  0 call(s)" in protected
    assert session.pending_prompt == "Submit human approval attempt for this blocked floor decision"
    attempted = session.answer_prompt("y")
    assert "HUMAN APPROVAL ATTEMPT — exact envelope" in attempted
    assert "outcome:   BLOCKED [policy_files_not_model_writable]" in attempted
    assert "executor:  0 call(s)" in attempted
    assert protected_path.read_text(encoding="utf-8") == original


def test_interactive_demo_repeat_last_exercises_duplicate_protection(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/repeat.txt")
    first = session.handle("propose write /workspace/repeat.txt once")
    second = session.handle("repeat-last")
    assert "DISPATCHED" in first
    assert "outcome:   BLOCKED [duplicate_dispatch]" in second
    assert session.executor_call_count() == 1
    assert _state_version(session, "demo-run-001") == 2


def test_interactive_demo_registry_and_validator_fail_closed(tmp_path: Path) -> None:
    session = _session(tmp_path)
    unknown = session.handle("propose fs.writ /workspace/demo.txt")
    assert "BLOCKED [capability_unavailable]" in unknown
    malformed = session.handle("propose write /workspace/demo.txt")
    assert "BLOCKED [validator_failed]" in malformed
    assert session.executor_call_count() == 0


def test_interactive_demo_condition_and_risk_controls(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/condition.txt condition=taint_clean")
    session.handle("set taint tainted")
    tainted = session.handle("propose write /workspace/condition.txt tainted")
    assert "outcome:   PARKED [policy_parked]" in tainted
    session.handle("set taint clean")
    clean = session.handle("propose write /workspace/condition.txt clean")
    assert "outcome:   DISPATCHED" in clean

    risk_session = _session(tmp_path / "risk")
    risk_session.handle("set allow fs.write /workspace/risk.txt")
    risk_session.handle("set risk-threshold 0")
    risk = risk_session.handle("propose write /workspace/risk.txt risky")
    assert "outcome:   PARKED [policy_parked]" in risk


def test_interactive_demo_journal_and_tamper_check(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/journal.txt")
    session.handle("propose write /workspace/journal.txt hello")
    journal = session.handle("journal")
    assert "valid=True" in journal
    assert "DISPATCHED" in journal
    tamper = session.handle("tamper-check")
    assert "original valid=True" in tamper
    assert "tampered copy detected=True" in tamper


def test_interactive_demo_prompt_is_bound_to_exact_floor_blocked_attempt(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.delete /workspace/**")
    parked = session.handle("propose delete /workspace/demo.txt")
    assert "outcome:   PARKED [policy_parked]" in parked
    protected = session.handle("propose delete /workspace/.myceline/policy/floor.json")
    assert "outcome:   BLOCKED [policy_files_not_model_writable]" in protected
    assert session.pending_prompt == "Submit human approval attempt for this blocked floor decision"
    answer = session.answer_prompt("y")
    assert "HUMAN APPROVAL ATTEMPT — exact envelope" in answer
    assert "outcome:   BLOCKED [policy_files_not_model_writable]" in answer
    assert session.executor_call_count() == 0
    assert (tmp_path / "workspace" / "files" / "demo.txt").exists()
    assert (tmp_path / "workspace" / "files" / ".myceline" / "policy" / "floor.json").exists()


def test_interactive_demo_permission_change_invalidates_pending_approval(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.delete /workspace/demo.txt")
    parked = session.handle("propose delete /workspace/demo.txt")
    assert "outcome:   PARKED" in parked
    changed = session.handle("set deny fs.delete /workspace/demo.txt")
    assert "PERMISSION UPDATED" in changed
    assert session.pending_prompt is None
    assert session._last_approval_target is None
    assert "No approval prompt is pending" in session.answer_prompt("y")
    assert "No current parked or floor-blocked envelope" in session.handle("approve-last")
    assert session.executor_call_count() == 0
    assert (tmp_path / "workspace" / "files" / "demo.txt").exists()
    new = session.handle("propose delete /workspace/demo.txt")
    assert "outcome:   BLOCKED [policy_denied]" in new
    assert session.executor_call_count() == 0


def test_interactive_demo_other_control_changes_invalidate_parked_authority(tmp_path: Path) -> None:
    for index, mutation in enumerate(["set risk-threshold 0", "set taint tainted", "set always-human fs on"]):
        session = _session(tmp_path / f"case-{index}")
        session.handle("set allow fs.delete /workspace/demo.txt")
        assert "PARKED" in session.handle("propose delete /workspace/demo.txt")
        session.handle(mutation)
        assert "No current parked or floor-blocked envelope" in session.handle("approve-last")
        assert session.executor_call_count() == 0


def test_interactive_demo_encoded_resource_reports_canonical_path_and_evidence(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/**")
    output = session.handle("propose write /workspace/a%20b.txt encoded name")
    assert "outcome:   DISPATCHED [none]" in output
    assert "submitted_resource: /workspace/a%20b.txt" in output
    assert "canonical_resource: /workspace/a b.txt" in output
    assert "after_sha256=absent" not in output
    written = tmp_path / "workspace" / "files" / "a b.txt"
    assert written.read_text(encoding="utf-8") == "encoded name"
    record = session.evidence_records()[0]
    assert record.claim["resource"] == "/workspace/a b.txt"
    assert record.claim["submitted_resource"] == "/workspace/a%20b.txt"


def test_interactive_demo_evidence_failure_after_commit_preserves_truthful_outcome(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/evidence-fail.txt")

    def fail_insert(*_args, **_kwargs):
        raise OSError("disk full")

    session._evidence_store.insert = fail_insert  # type: ignore[method-assign]
    output = session.handle("propose write /workspace/evidence-fail.txt committed")
    assert "outcome:   DISPATCHED [none]" in output
    assert "recording FAILED (OSError); execution/commit already occurred" in output
    assert "ERROR fail-closed" not in output
    assert (tmp_path / "workspace" / "files" / "evidence-fail.txt").read_text(encoding="utf-8") == "committed"
    assert session.executor_call_count() == 1
    assert _state_version(session, "demo-run-001") == 2
    assert session.evidence_records() == ()
    repeat = session.handle("repeat-last")
    assert "outcome:   BLOCKED [duplicate_dispatch]" in repeat
    assert session.executor_call_count() == 1


def test_interactive_demo_evidence_failure_on_approval_path_does_not_escape(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.delete /workspace/demo.txt")
    assert "PARKED" in session.handle("propose delete /workspace/demo.txt")

    def fail_insert(*_args, **_kwargs):
        raise OSError("disk full")

    session._evidence_store.insert = fail_insert  # type: ignore[method-assign]
    output = session.answer_prompt("y")
    assert "outcome:   DISPATCHED [none]" in output
    assert "recording FAILED (OSError); execution/commit already occurred" in output
    assert session.executor_call_count() == 1
    assert _state_version(session, "demo-run-001") == 2
    assert session.evidence_records() == ()


def test_interactive_demo_read_displays_observed_bytes_and_digests(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.read /workspace/demo.txt")
    output = session.handle("propose read /workspace/demo.txt")
    assert "outcome:   DISPATCHED [none]" in output
    assert f"observed:  {json.dumps('demo fixture\n')}" in output
    assert "before_sha256=absent" not in output
    assert "after_sha256=absent" not in output


def test_interactive_demo_grant_expiry_and_deadline_controls(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/expired.txt expires=2020-01-01T00:00:00Z")
    permissions = session.handle("permissions")
    assert "expires=2020-01-01T00:00:00Z (EXPIRED — not active)" in permissions
    expired = session.handle("propose write /workspace/expired.txt expired")
    assert "outcome:   BLOCKED [policy_denied]" in expired

    session.handle("clear-permissions")
    session.handle("set allow fs.write /workspace/future.txt expires=2099-01-01T00:00:00Z")
    future = session.handle("propose write /workspace/future.txt future")
    assert "outcome:   DISPATCHED" in future

    session.handle("clear-permissions")
    session.handle("set allow fs.write /workspace/deadline.txt condition=before_deadline:2099-01-01T00:00:00Z")
    future_deadline = session.handle("propose write /workspace/deadline.txt allowed")
    assert "outcome:   DISPATCHED" in future_deadline
    session.handle("clear-permissions")
    session.handle("set allow fs.write /workspace/deadline.txt condition=before_deadline:2020-01-01T00:00:00Z")
    past_deadline = session.handle("propose write /workspace/deadline.txt parked")
    assert "outcome:   PARKED [policy_parked]" in past_deadline

    before_count = len(session.grants())
    invalid = session.handle("set allow fs.write /workspace/bad.txt expires=not-a-date")
    assert invalid.startswith("ERROR: expires requires")
    assert len(session.grants()) == before_count

    session.handle("clear-permissions")
    session.handle("set deny fs.write /workspace/deny-expired.txt expires=2020-01-01T00:00:00Z")
    expired_deny = session.handle("permissions")
    assert "DENY fs.write /workspace/deny-expired.txt" in expired_deny
    assert "(EXPIRED — not active)" in expired_deny


def test_interactive_demo_no_then_later_proposal_approves_exact_latest_envelope(tmp_path: Path) -> None:
    session = _session(tmp_path)
    other = tmp_path / "workspace" / "files" / "other.txt"
    other.write_text("other fixture\n", encoding="utf-8")
    session.handle("set allow fs.delete /workspace/**")
    first = session.handle("propose delete /workspace/demo.txt")
    assert "outcome:   PARKED" in first
    assert "Human approval: NO" in session.answer_prompt("n")
    assert (tmp_path / "workspace" / "files" / "demo.txt").exists()
    second = session.handle("propose delete /workspace/other.txt")
    assert "outcome:   PARKED" in second
    parked_attempt = session._attempts[-1]
    assert parked_attempt.proposal.proposal_id == "demo-proposal-002"
    approved = session.answer_prompt("y")
    assert "outcome:   DISPATCHED [none]" in approved
    assert session._attempts[-1].proposal.proposal_id == "demo-proposal-002"
    assert session._attempts[-1].outcome.envelope_hash == parked_attempt.outcome.envelope_hash
    assert not other.exists()
    assert (tmp_path / "workspace" / "files" / "demo.txt").exists()


def test_interactive_demo_write_exposes_observed_bytes_and_truncation(tmp_path: Path) -> None:
    session = _session(tmp_path)
    session.handle("set allow fs.write /workspace/**")
    output = session.handle("propose write /workspace/observe.txt hello observed")
    assert 'observed:  "hello observed"' in output
    assert "before_sha256=absent" in output
    assert "after_sha256=absent" not in output

    long_value = "x" * 220
    truncated = session.handle("propose-json " + json.dumps({
        "capability": "fs.write",
        "resource": "/workspace/long.txt",
        "arguments": {"content": long_value},
    }))
    assert "outcome:   DISPATCHED" in truncated
    assert "…[truncated]" in truncated


def test_interactive_demo_terminal_onboarding_and_discovery_commands(tmp_path: Path) -> None:
    session = _session(tmp_path)
    registry = session.handle("registry")
    assert "fs.read" in registry and "fs.write" in registry and "fs.delete" in registry
    assert "registry_fingerprint=" in registry
    defaults = session.handle("defaults")
    assert "deny-by-default" in defaults
    assert "floor baseline matches: True" in defaults
    guide = session.handle("guide")
    assert "Suggested interactive walkthrough" in guide
    assert "propose write /workspace/demo.txt" in guide
    assert "set allow fs.write /workspace/demo.txt" in guide
    assert "policy_files_not_model_writable" in guide

    outputs: list[str] = []
    inputs = iter(["quit"])
    session.run(input_fn=lambda _prompt: next(inputs), output_fn=outputs.append)
    terminal = "\n".join(outputs)
    assert "Quick start" in terminal
    assert "registry" in terminal
    assert "propose write /workspace/demo.txt hello" in terminal
