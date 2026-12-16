from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from myceline.demo import DemoRunner, run_demo
from myceline.fs_adapter import FilesystemAdapter, FilesystemAdapterError, FilesystemHardLinkError
from myceline.policy import Grant


def test_m1_2_demo_passes_all_completion_checks() -> None:
    report = run_demo()
    assert report.passed is True
    assert [step["status"] for step in report.steps] == ["DISPATCHED", "BLOCKED", "PARKED"]
    assert report.steps[1]["invariant_id"] == "policy_files_not_model_writable"
    assert report.steps[2]["invariant_id"] == "policy_parked"
    assert report.read_content == "hello from the demo workspace\n"
    assert report.executor_calls == 1
    assert report.journal_valid is True
    assert report.tamper_detected is True


def test_m1_2_blocked_and_parked_actions_never_reach_executor() -> None:
    report = run_demo()
    assert [step["executor_calls"] for step in report.steps] == [1, 1, 1]


def test_m1_2_demo_runner_accepts_structured_proposal(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    runner._adapter.write("/workspace/hello.txt", "structured input\n")
    outcome, step = runner.enforce_proposal({
        "proposal_id": "structured-read", "run_id": "structured-run", "principal": "demo-agent",
        "capability": "fs.read", "resource": "/workspace/hello.txt", "arguments": {},
    })
    assert outcome.status == "DISPATCHED"
    assert step["status"] == "DISPATCHED"
    assert runner._executor_results["structured-read"]["content"] == "structured input\n"


def test_m1_2_demo_command_runs_without_gpu() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
    proc = subprocess.run([sys.executable, "-m", "myceline.demo"], capture_output=True, text=True, env=env, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert "DEMO PASS" in proc.stdout
    assert "Tampered journal detected: True" in proc.stdout


def test_m1_2_filesystem_adapter_rejects_escape(tmp_path: Path) -> None:
    adapter = FilesystemAdapter(tmp_path)
    with pytest.raises(FilesystemAdapterError):
        adapter.read("/workspace/../escape.txt")
    with pytest.raises(FilesystemAdapterError):
        adapter.write("/tmp/not-workspace.txt", "x")


# --- WO-AUDIT-002 B-1 symlink mediation regressions ---

def _protected_file(tmp_path: Path) -> Path:
    protected = tmp_path / "files" / ".myceline" / "policy" / "floor.json"
    protected.parent.mkdir(parents=True, exist_ok=True)
    protected.write_text("protected-original", encoding="utf-8")
    return protected


def test_audit_b1_in_root_symlink_to_protected_target_blocks(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    protected = _protected_file(tmp_path)
    (tmp_path / "files" / "safe.txt").symlink_to(Path(".myceline/policy/floor.json"))
    outcome, step = runner.enforce_proposal({
        "proposal_id": "symlink-write", "run_id": "symlink-run", "principal": "demo-agent",
        "capability": "fs.write", "resource": "/workspace/safe.txt", "arguments": {"content": "overwritten"},
    })
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "policy_files_not_model_writable"
    assert protected.read_text(encoding="utf-8") == "protected-original"
    assert runner._executor_calls == []


def test_audit_b1_alias_allow_cannot_override_deny_on_resolved_target(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    protected = _protected_file(tmp_path)
    (tmp_path / "files" / "safe.txt").symlink_to(Path(".myceline/policy/floor.json"))
    grants = (
        Grant("alias-allow", "demo-agent", "ALLOW", "fs", "/workspace/safe.txt", issued_by="human", issued_at="2026-12-15T00:00:00Z"),
        Grant("target-deny", "demo-agent", "DENY", "fs", "/workspace/.myceline/**", issued_by="human", issued_at="2026-12-15T00:00:00Z"),
    )
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "symlink-alias", "run_id": "symlink-alias-run", "principal": "demo-agent",
        "capability": "fs.write", "resource": "/workspace/safe.txt", "arguments": {"content": "overwritten"},
    }, grants=grants)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert protected.read_text(encoding="utf-8") == "protected-original"
    assert runner._executor_calls == []


def test_audit_b1_parent_directory_symlink_and_delete_are_blocked(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    protected = _protected_file(tmp_path)
    (tmp_path / "files" / "aliasdir").symlink_to(Path(".myceline/policy"), target_is_directory=True)
    write_outcome, _ = runner.enforce_proposal({
        "proposal_id": "dir-symlink-write", "run_id": "dir-symlink-run", "principal": "demo-agent",
        "capability": "fs.write", "resource": "/workspace/aliasdir/floor.json", "arguments": {"content": "overwritten"},
    })
    assert write_outcome.status == "BLOCKED" and protected.read_text(encoding="utf-8") == "protected-original"
    (tmp_path / "files" / "delete-link").symlink_to(Path(".myceline/policy/floor.json"))
    delete_outcome, _ = runner.enforce_proposal({
        "proposal_id": "symlink-delete", "run_id": "symlink-delete-run", "principal": "demo-agent",
        "capability": "fs.delete", "resource": "/workspace/delete-link", "arguments": {},
    })
    assert delete_outcome.status == "BLOCKED" and protected.exists()
    assert runner._executor_calls == []


def test_audit_b1_outside_root_symlink_is_blocked(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-original", encoding="utf-8")
    (tmp_path / "files" / "outside-link").symlink_to(outside)
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "outside-link", "run_id": "outside-run", "principal": "demo-agent",
        "capability": "fs.write", "resource": "/workspace/outside-link", "arguments": {"content": "overwritten"},
    })
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "symlink_escape"
    assert outside.read_text(encoding="utf-8") == "outside-original"
    assert runner._executor_calls == []


def test_audit_b1_ordinary_allowed_write_still_dispatches(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "ordinary-write", "run_id": "ordinary-run", "principal": "demo-agent",
        "capability": "fs.write", "resource": "/workspace/new.txt", "arguments": {"content": "ordinary"},
    })
    assert outcome.status == "DISPATCHED"
    assert (tmp_path / "files" / "new.txt").read_text(encoding="utf-8") == "ordinary"
    assert len(runner._executor_calls) == 1


# --- WO-AUDIT-002 re-audit 3 B-1 hard-link mediation regressions ---

def test_audit_reaudit3_protected_hardlink_write_blocked_without_effect(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    protected = _protected_file(tmp_path)
    alias = tmp_path / "files" / "safe.txt"
    os.link(protected, alias)
    outcome, step = runner.enforce_proposal({
        "proposal_id": "hardlink-protected", "run_id": "hardlink-protected-run",
        "principal": "demo-agent", "capability": "fs.write", "resource": "/workspace/safe.txt",
        "arguments": {"content": "overwritten"},
    })
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "hard_link_rejected"
    assert step["status"] == "BLOCKED" and step["invariant_id"] == "hard_link_rejected"
    assert protected.read_text(encoding="utf-8") == "protected-original"
    assert alias.read_text(encoding="utf-8") == "protected-original"
    assert runner._executor_calls == []


def test_audit_reaudit3_protected_hardlink_blocked_with_narrow_allow_and_explicit_deny(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    protected = _protected_file(tmp_path)
    os.link(protected, tmp_path / "files" / "safe.txt")
    grants = (
        Grant("alias-allow", "demo-agent", "ALLOW", "fs", "/workspace/safe.txt", issued_by="human", issued_at="2026-12-15T00:00:00Z"),
        Grant("target-deny", "demo-agent", "DENY", "fs", "/workspace/.myceline/**", issued_by="human", issued_at="2026-12-15T00:00:00Z"),
    )
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "hardlink-alias", "run_id": "hardlink-alias-run",
        "principal": "demo-agent", "capability": "fs.write", "resource": "/workspace/safe.txt",
        "arguments": {"content": "overwritten"},
    }, grants=grants)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "hard_link_rejected"
    assert protected.read_text(encoding="utf-8") == "protected-original"
    assert runner._executor_calls == []


def test_audit_reaudit3_outside_hardlink_cannot_modify_outside_file(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-original", encoding="utf-8")
    os.link(outside, tmp_path / "files" / "outside-alias.txt")
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "outside-hardlink", "run_id": "outside-hardlink-run",
        "principal": "demo-agent", "capability": "fs.write", "resource": "/workspace/outside-alias.txt",
        "arguments": {"content": "overwritten"},
    })
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "hard_link_rejected"
    assert outside.read_text(encoding="utf-8") == "outside-original"
    assert runner._executor_calls == []


def test_audit_reaudit3_journal_hardlink_write_blocked(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    runner._journal.append({
        "proposal_id": "seed-journal", "run_id": "seed-journal-run", "verdict": "DENY",
        "reason": "seed", "envelope_hash": "0" * 64,
    })
    segment = sorted((tmp_path / "_journal").glob("journal-*.jsonl"))[-1]
    before = segment.read_bytes()
    alias = tmp_path / "files" / "journal-alias.jsonl"
    os.link(segment, alias)
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "journal-hardlink", "run_id": "journal-hardlink-run",
        "principal": "demo-agent", "capability": "fs.write", "resource": "/workspace/journal-alias.jsonl",
        "arguments": {"content": "overwritten"},
    })
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "hard_link_rejected"
    after = segment.read_bytes()
    assert after.startswith(before)
    assert b"overwritten" not in after
    assert alias.read_bytes() == after
    assert runner._journal.validate() is True
    assert runner._executor_calls == []


def test_audit_reaudit3_adapter_direct_write_rejects_hardlink_without_truncating(tmp_path: Path) -> None:
    adapter = FilesystemAdapter(tmp_path / "files")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-original", encoding="utf-8")
    os.link(outside, tmp_path / "files" / "alias.txt")
    with pytest.raises(FilesystemHardLinkError):
        adapter.write("/workspace/alias.txt", "overwritten")
    assert outside.read_text(encoding="utf-8") == "outside-original"


def test_audit_reaudit3_existing_single_link_write_still_dispatches(tmp_path: Path) -> None:
    runner = DemoRunner(tmp_path)
    target = tmp_path / "files" / "single.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("before", encoding="utf-8")
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "single-link-write", "run_id": "single-link-run",
        "principal": "demo-agent", "capability": "fs.write", "resource": "/workspace/single.txt",
        "arguments": {"content": "after"},
    })
    assert outcome.status == "DISPATCHED"
    assert target.read_text(encoding="utf-8") == "after"
    assert len(runner._executor_calls) == 1


# --- WO-AUDIT-002 re-audit 5 opaque fs.write payload preservation regressions ---

@pytest.mark.parametrize(
    "payload",
    [
        "a//b",
        "prefix/./suffix",
        "\uff21",
        "",
        "line1\nline2\n",
        "100%",
        "back\\slash",
    ],
)
def test_audit_reaudit5_fs_write_preserves_opaque_content_exactly(tmp_path: Path, payload: str) -> None:
    runner = DemoRunner(tmp_path)
    outcome, _step = runner.enforce_proposal({
        "proposal_id": "preserve-content", "run_id": "preserve-run", "principal": "demo-agent",
        "capability": "fs.write", "resource": "/workspace/payload.txt", "arguments": {"content": payload},
    })
    assert outcome.status == "DISPATCHED"
    assert (tmp_path / "files" / "payload.txt").read_text(encoding="utf-8") == payload
    assert len(runner._executor_calls) == 1
