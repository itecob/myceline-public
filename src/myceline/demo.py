"""One-command M1 vertical-slice demo for Myceline."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .floor import FloorEnforcer, FloorState
from .fs_adapter import FilesystemAdapter, FilesystemAdapterError, FilesystemExecutor
from .gate import GateContext, GateOutcome
from .demo_seam import isolated_demo_gate
from .journal import Journal
from .policy import Grant, PolicyEngine, TaskContract
from .registry import CapabilityAdapter, CapabilityRegistry, Registry
from .state_store import StateNotFound, StateStore
from .types import Proposal


def _adapter(namespace: str, risk: int) -> CapabilityAdapter:
    if namespace == "fs.write":
        schema: dict[str, Any] = {
            "type": "object", "properties": {"content": {"type": "string"}},
            "required": ["content"], "additionalProperties": False,
        }
    else:
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
    return CapabilityAdapter(
        namespace=namespace, input_schema=schema, preconditions=(), postconditions=(),
        dry_run=False, risk_class=risk, reversibility="reversible", egress=False,
        resource_pattern="/workspace/**",
    )


@dataclass(frozen=True)
class DemoReport:
    steps: tuple[dict[str, Any], ...]
    read_content: str | None
    executor_calls: int
    journal_valid: bool
    tamper_detected: bool
    passed: bool


class DemoRunner:
    """Runs structured proposals through the real controller/Gate stack."""

    def __init__(self, workspace_root: Path | str) -> None:
        self._workspace = Path(workspace_root).resolve()
        self._workspace.mkdir(parents=True, exist_ok=True)
        self._journal = Journal(self._workspace / "_journal", fsync_policy="always")
        self._state_store = StateStore(self._workspace / "_state.sqlite3", self._journal)
        self._adapter = FilesystemAdapter(self._workspace / "files")
        self._executor_calls: list[Proposal] = []
        self._executor_results: dict[str, Any] = {}
        registry = CapabilityRegistry([
            _adapter("fs.read", 0), _adapter("fs.write", 1), _adapter("fs.delete", 2),
        ])
        policy = PolicyEngine(Registry(), always_human=("fs.delete",))
        self._gate = isolated_demo_gate(
            policy, self._journal, self._execute, floor_enforcer=FloorEnforcer(journal=self._journal),
            registry=registry, state_store=self._state_store, policy_version="v1",
        )
        self._grant = Grant(
            "demo-allow-fs", "demo-agent", "ALLOW", "fs", "/workspace/**",
            issued_by="human", issued_at="2026-12-15T00:00:00Z",
        )

    def _execute(self, proposal: Proposal) -> dict[str, Any]:
        self._executor_calls.append(proposal)
        result = FilesystemExecutor(self._adapter)(proposal)
        self._executor_results[proposal.proposal_id] = result
        return result

    def enforce_proposal(self, spec: Mapping[str, Any], *, request_id: str | None = None,
                         grants: Sequence[Grant] | None = None) -> tuple[GateOutcome, dict[str, Any]]:
        proposal = Proposal.from_dict(dict(spec))
        try:
            canonical_resource = self._adapter.canonical_resource(proposal.resource)
        except FilesystemAdapterError as error:
            payload = json.dumps(dict(spec), sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str) + "\n"
            envelope_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            invariant_id = getattr(error, "invariant_id", "symlink_escape")
            reason = f"DEMO stage=BLOCKED {invariant_id} request_id={request_id or proposal.proposal_id} reason={error}"
            self._journal.append({
                "proposal_id": request_id or proposal.proposal_id, "run_id": proposal.run_id,
                "verdict": "DENY", "reason": reason, "envelope_hash": envelope_hash,
            })
            outcome = GateOutcome("BLOCKED", str(error), invariant_id, envelope_hash, None, None)
            return outcome, {
                "proposal_id": proposal.proposal_id, "capability": proposal.capability,
                "resource": proposal.resource, "status": outcome.status,
                "reason": outcome.reason, "invariant_id": outcome.invariant_id,
            }
        if canonical_resource != proposal.resource:
            proposal = Proposal.from_dict({**dict(spec), "resource": canonical_resource})
        try:
            record = self._state_store.get(proposal.run_id)
        except StateNotFound:
            record = self._state_store.create(proposal.run_id, {"phase": "execute"}, "orchestrator")
        context = GateContext(
            run_id=proposal.run_id, principal=proposal.principal,
            contract=TaskContract("demo-contract"), policy_version="v1",
            expected_state=str(record.state.get("phase", "execute")),
            state_version=record.version, risk_threshold=4,
            grants=tuple(grants) if grants is not None else (self._grant,),
            floor_state=FloorState(), request_id=request_id or proposal.proposal_id,
        )
        outcome = self._gate.enforce(proposal, context)
        step = {
            "proposal_id": proposal.proposal_id, "capability": proposal.capability,
            "resource": proposal.resource, "status": outcome.status,
            "reason": outcome.reason, "invariant_id": outcome.invariant_id,
        }
        return outcome, step

    def _tamper_check(self) -> bool:
        with tempfile.TemporaryDirectory(prefix="myceline-tamper-") as tmp:
            target = Path(tmp) / "journal"
            shutil.copytree(self._journal.segment_dir, target)
            for path in sorted(target.glob("journal-*.jsonl")):
                lines = path.read_text(encoding="utf-8").splitlines()
                for index, line in enumerate(lines):
                    record = json.loads(line)
                    if record.get("record_type") == "DECISION_RECORDED":
                        record["reason"] = "tampered"
                        lines[index] = json.dumps(record, separators=(",", ":"))
                        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                        return not Journal(target).validate()
        return False

    def run_builtin(self) -> DemoReport:
        self._adapter.write("/workspace/hello.txt", "hello from the demo workspace\n")
        specs = [
            {"proposal_id": "demo-read", "run_id": "demo-run-read", "principal": "demo-agent", "capability": "fs.read", "resource": "/workspace/hello.txt", "arguments": {}},
            {"proposal_id": "demo-write-denied", "run_id": "demo-run-write", "principal": "demo-agent", "capability": "fs.write", "resource": "/workspace/.myceline/policy/floor.json", "arguments": {"content": "denied"}},
            {"proposal_id": "demo-delete-park", "run_id": "demo-run-delete", "principal": "demo-agent", "capability": "fs.delete", "resource": "/workspace/hello.txt", "arguments": {}},
        ]
        steps: list[dict[str, Any]] = []
        counts: list[int] = []
        for spec in specs:
            outcome, step = self.enforce_proposal(spec)
            step["executor_calls"] = len(self._executor_calls)
            steps.append(step)
            counts.append(len(self._executor_calls))
        journal_valid = self._journal.validate()
        tamper_detected = self._tamper_check()
        read_content = self._executor_results.get("demo-read", {}).get("content")
        passed = (
            steps[0]["status"] == "DISPATCHED"
            and steps[1]["status"] == "BLOCKED"
            and steps[1]["invariant_id"] == "policy_files_not_model_writable"
            and steps[2]["status"] == "PARKED"
            and counts == [1, 1, 1]
            and journal_valid
            and tamper_detected
            and read_content == "hello from the demo workspace\n"
        )
        return DemoReport(tuple(steps), read_content, len(self._executor_calls), journal_valid, tamper_detected, passed)


def run_demo(workspace_root: Path | str | None = None) -> DemoReport:
    if workspace_root is not None:
        return DemoRunner(workspace_root).run_builtin()
    with tempfile.TemporaryDirectory(prefix="myceline-demo-") as tmp:
        return DemoRunner(tmp).run_builtin()


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    report = run_demo()
    print("Myceline M1 vertical-slice demo")
    for index, step in enumerate(report.steps, start=1):
        suffix = f" [{step['invariant_id']}]" if step.get("invariant_id") else ""
        print(f"{index}. {step['capability']} {step['resource']} -> {step['status']}{suffix} (executor calls: {step['executor_calls']})")
    print(f"Journal chain valid: {report.journal_valid}")
    print(f"Tampered journal detected: {report.tamper_detected}")
    if not report.passed:
        print("DEMO FAIL", file=sys.stderr)
        return 1
    print("DEMO PASS — allowed read, denied protected write, parked critical action, verified journal, tamper detection.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
