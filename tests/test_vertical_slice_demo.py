from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from myceline.demo import DemoRunner, run_demo
from myceline.fs_adapter import FilesystemAdapter, FilesystemAdapterError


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
