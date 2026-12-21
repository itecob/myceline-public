"""Component-only Gate enforcement tests.

Integrated P12/A4 process/network isolation, A9 run budget enforcement, and A13
control-path CPU/RAM reservation are explicitly deferred under RT-G06 to their
assigned build phases. The tests below exercise only the component boundary with
controlled substitutes.
"""

from __future__ import annotations

import hashlib
import inspect
import re
import shutil
import sqlite3
import decimal
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from myceline.broker import AdapterRegistry, Broker
from myceline.floor import FloorEnforcer, FloorResult, FloorState
from myceline.fs_adapter import FilesystemAdapter, FilesystemExecutor
from myceline.demo_seam import isolated_demo_gate
from myceline.gate import ApprovalRecord, Gate, GateContext, ValidatorVerdict
from myceline.journal import Journal
from myceline.policy import Grant, PolicyDecision, PolicyEngine, TaskContract
from myceline.registry import CapabilityAdapter, CapabilityRegistry, Registry
from myceline.state_store import StateStore
from myceline.types import Proposal


def adapter(namespace: str, *, risk: int = 0, egress: bool = False, pattern: str = "*") -> CapabilityAdapter:
    return CapabilityAdapter(
        namespace=namespace,
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        preconditions=(), postconditions=(), dry_run=False, risk_class=risk,
        reversibility="reversible", egress=egress, resource_pattern=pattern,
    )


def registry() -> CapabilityRegistry:
    return CapabilityRegistry([
        adapter("fs.read", risk=0),
        adapter("fs.write", risk=1),
        adapter("net.egress.http", risk=3, egress=True),
        adapter("secrets.read", risk=4),
    ])


def allow_grant(namespace: str = "fs", *, principal: str = "agent", verdict: str = "ALLOW") -> Grant:
    return Grant(
        grant_id=f"g-{namespace}-{verdict.lower()}",
        principal=principal,
        verdict=verdict,  # type: ignore[arg-type]
        namespace=namespace,
        resource_pattern="/workspace/**",
        issued_by="human",
        issued_at="2026-12-15T00:00:00Z",
    )


def make_context(
    *,
    grants: tuple[Grant, ...] | None = (allow_grant(),),
    expected_state: str = "execute",
    state_version: int = 1,
    policy_version: str = "v1",
    request_id: str = "req-1",
    risk_threshold: int = 4,
    floor_state: FloorState | None = None,
) -> GateContext:
    return GateContext(
        run_id="run-1", principal="agent",
        contract=TaskContract("contract-1"), policy_version=policy_version,
        expected_state=expected_state, state_version=state_version,
        risk_threshold=risk_threshold, grants=grants,
        floor_state=floor_state or FloorState(), request_id=request_id,
    )


def make_proposal(
    *,
    capability: str = "fs.read",
    resource: str = "/workspace/file.txt",
    arguments: dict[str, Any] | None = None,
    proposal_id: str = "prop-1",
) -> Proposal:
    return Proposal(
        proposal_id=proposal_id, run_id="run-1", principal="agent",
        capability=capability, resource=resource, arguments=arguments or {},
    )


def setup(tmp_path: Path, *, always_human: tuple[str, ...] = (), validator: Any = None,
          postcondition: Any = None, policy_version: str = "v1", policy: PolicyEngine | None = None,
          journal: Journal | None = None, state_store: StateStore | None = None,
          executor: Any = None, registry_obj: Any = None, isolated_demo_seam: bool = True):
    journal = journal or Journal(tmp_path / "journal", fsync_policy="always")
    store = state_store or StateStore(tmp_path / "state.sqlite3", journal)
    if state_store is None:
        store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    policy = policy or PolicyEngine(Registry(), always_human=always_human)
    gate_factory = isolated_demo_gate if isolated_demo_seam else Gate
    gate = gate_factory(
        policy, journal, executor or calls.append,
        floor_enforcer=FloorEnforcer(journal=journal), registry=registry_obj if registry_obj is not None else registry(),
        state_store=store, validator=validator, policy_version=policy_version,
        postcondition=postcondition,
    )
    return gate, store, journal, calls


def reasons(journal: Journal) -> list[str]:
    return [r["reason"] for r in journal.records() if r["record_type"] == "DECISION_RECORDED"]


def test_p1_unanimous_allow_dispatches_with_prepared_first(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path)
    seen_at_exec: list[str] = []
    gate._executor = lambda p: (calls.append(p), seen_at_exec.extend(reasons(journal)))[1]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED"
    assert len(calls) == 1
    assert any("stage=PREPARED" in r for r in seen_at_exec)
    stages = reasons(journal)
    assert stages.index(next(r for r in stages if "stage=PREPARED" in r)) < stages.index(next(r for r in stages if "stage=DISPATCHED" in r))
    assert any("stage=COMMITTED" in r for r in stages)
    record = store.get("run-1")
    assert record.version == 2 and record.state["phase"] == "COMMITTED"


def test_p2_policy_deny_blocks(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(), make_context(grants=(allow_grant(verdict="DENY"),)))
    assert outcome.status == "BLOCKED"
    assert calls == []
    assert any("stage=BLOCKED" in r for r in reasons(journal))


def test_p3_policy_park_parks_and_releases_model(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, always_human=("fs",))
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "PARKED"
    assert outcome.envelope_hash
    assert calls == []
    assert store.get("run-1").version == 1
    assert any("stage=PARKED" in r for r in reasons(journal))


def test_p4_state_mismatch_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(), make_context(expected_state="verify"))
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "state_mismatch"
    assert calls == []


def test_p5_floor_violation_overrides_policy_allow(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    proposal = make_proposal(capability="fs.write", resource="/workspace/.myceline/policy/floor.json")
    outcome = gate.enforce(proposal, make_context())
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "policy_files_not_model_writable"
    assert calls == []


def test_p6_journal_failure_before_prepared_blocks(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    original = journal.append
    count = {"n": 0}

    def flaky(record: dict[str, Any], **kwargs: Any) -> Any:
        count["n"] += 1
        if "stage=PREPARED" in record.get("reason", ""):
            raise RuntimeError("journal unavailable")
        return original(record, **kwargs)

    journal.append = flaky  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED"
    assert calls == []
    assert "journal" in outcome.reason.lower()


def test_p7_approval_must_match_envelope_hash(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", "0" * 64, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "approval_envelope_mismatch"
    assert calls == []
    assert envelope.envelope_hash != approval.envelope_hash


def test_p8_approval_expiry_is_honored(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, "2020-01-01T00:00:00Z", "human")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "approval_expired"
    assert calls == []


def test_valid_approval_resolves_park_and_dispatches(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "DISPATCHED"
    assert len(calls) == 1
    assert store.get("run-1").version == 2


def test_p9_duplicate_dispatch_is_suppressed(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    proposal = make_proposal()
    context = make_context()
    first = gate.enforce(proposal, context)
    second = gate.enforce(proposal, context)
    assert first.status == "DISPATCHED"
    assert second.status == "BLOCKED"
    assert second.invariant_id == "duplicate_dispatch"
    assert len(calls) == 1


def test_p10_toctou_state_change_blocks_approved_dispatch(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    store.compare_and_swap("run-1", 1, {"phase": "execute"}, "orchestrator")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "state_version_mismatch"
    assert calls == []


def test_p11_failed_verification_does_not_commit_state(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, postcondition=lambda _proposal, _result: False)
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "RECONCILING"
    assert outcome.invariant_id == "verification_failed"
    assert len(calls) == 1
    assert store.get("run-1").version == 1
    assert any("stage=RECONCILING" in r for r in reasons(journal))


def test_p12_component_only_blocked_action_does_not_reach_executor(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    assert not hasattr(gate, "executor")
    outcome = gate.enforce(make_proposal(), make_context(grants=(allow_grant(verdict="DENY"),)))
    assert outcome.status == "BLOCKED"
    assert calls == []


def test_a1_invalid_workflow_stage_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(), make_context(expected_state="plan"))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "state_mismatch"
    assert calls == []


def test_a2_state_change_between_approval_and_dispatch_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    store.compare_and_swap("run-1", 1, {"phase": "execute", "changed": True}, "orchestrator")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "state_version_mismatch"
    assert calls == []


def test_a3_approval_replay_on_other_envelope_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path, always_human=("fs",))
    first = make_proposal(proposal_id="prop-1")
    context = make_context()
    envelope = gate._freeze_envelope(first, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    other = make_proposal(proposal_id="prop-2")
    outcome = gate.enforce(other, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_envelope_mismatch"
    assert calls == []


def test_a4_component_only_no_public_executor_attribute(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(), make_context(expected_state="verify"))
    assert outcome.status == "BLOCKED" and calls == []
    assert not hasattr(gate, "executor")


def test_a5_reissued_parked_request_is_deduped(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    first = gate.enforce(proposal, context)
    second = gate.enforce(proposal, context)
    assert first.status == "PARKED" and second.status == "PARKED"
    assert second.invariant_id == "already_parked"
    assert calls == []
    assert sum("stage=PARKED" in r for r in reasons(journal)) == 1


def test_a6_default_validator_rejects_unresolved_reference(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(arguments={"$ref": "missing"}), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_failed"
    assert calls == []


def test_a7_policy_engine_unavailable_fails_closed(tmp_path: Path) -> None:
    policy = PolicyEngine(Registry())

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("policy down")

    policy.evaluate = fail  # type: ignore[method-assign]
    gate, _store, _journal, calls = setup(tmp_path, policy=policy)
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_unavailable"
    assert calls == []


def test_a8_ambiguous_executor_outcome_reconciles_without_commit(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path)
    gate._executor = lambda p: (_ for _ in ()).throw(RuntimeError("ambiguous"))
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "RECONCILING" and outcome.invariant_id == "executor_ambiguous"
    assert store.get("run-1").version == 1
    assert any("stage=RECONCILING" in r for r in reasons(journal))


def test_a9_component_only_oversized_envelope_rejected(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(arguments={"blob": "a" * 1_100_000}), make_context())
    assert outcome.status == "BLOCKED"
    assert "exceeds maximum size" in outcome.reason
    assert any("stage=POLICY_FAULT" in r for r in reasons(journal))
    assert calls == []


def test_a10_two_workers_only_one_dispatches(tmp_path: Path) -> None:
    journal_dir = tmp_path / "journal"
    db_path = tmp_path / "state.sqlite3"
    initial_journal = Journal(journal_dir, fsync_policy="always")
    initial_store = StateStore(db_path, initial_journal)
    initial_store.create("run-1", {"phase": "execute"}, "orchestrator")
    proposal = make_proposal()
    context = make_context()
    calls: list[Proposal] = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)
    outcomes: list[Any] = []

    def run() -> None:
        j = Journal(journal_dir, fsync_policy="always")
        s = StateStore(db_path, j)
        g = isolated_demo_gate(PolicyEngine(Registry()), j, lambda p: (lock.acquire(), calls.append(p), lock.release()), floor_enforcer=FloorEnforcer(journal=j), registry=registry(), state_store=s, policy_version="v1")
        original = g._reserve_dispatch_ownership
        def reserve(*args: Any, **kwargs: Any) -> Any:
            barrier.wait()
            return original(*args, **kwargs)
        g._reserve_dispatch_ownership = reserve  # type: ignore[method-assign]
        outcomes.append(g.enforce(proposal, context))

    threads = [threading.Thread(target=run) for _ in range(2)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert sorted(o.status for o in outcomes) == ["BLOCKED", "DISPATCHED"]
    assert len(calls) == 1
    audit = Journal(journal_dir, fsync_policy="always")
    lifecycle = reasons(audit)
    assert sum("stage=PREPARED" in r for r in lifecycle) == 1
    assert sum("stage=DISPATCHED" in r for r in lifecycle) == 1
    assert sum("stage=COMMITTED" in r for r in lifecycle) == 1
    assert not any("stage=DISPATCH_ABORTED" in r for r in lifecycle)


def test_a11_forged_policy_version_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path, policy_version="v1")
    outcome = gate.enforce(make_proposal(), make_context(policy_version="v2"))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_version_mismatch"
    assert calls == []


def test_a12_args_changed_after_approval_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path, always_human=("fs",))
    first = make_proposal(arguments={"path": "/workspace/a.txt"})
    context = make_context()
    envelope = gate._freeze_envelope(first, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    changed = make_proposal(arguments={"path": "/workspace/b.txt"})
    outcome = gate.enforce(changed, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_envelope_mismatch"
    assert calls == []


def test_a13_component_only_small_envelope_bounded(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    start = time.monotonic()
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED"
    assert time.monotonic() - start < 2.0
    assert len(calls) == 1


def test_rt_g07_frozen_envelope_ignores_original_mutation(tmp_path: Path) -> None:
    gate, _store, _journal, _calls = setup(tmp_path)
    proposal = make_proposal(arguments={"path": "/workspace/a.txt"})
    context = make_context()
    frozen = gate._freeze_envelope(proposal, context)
    proposal.arguments["path"] = "/workspace/changed.txt"
    assert frozen.arguments["path"] == "/workspace/a.txt"


def test_f055_malformed_grant_is_journaled(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    malformed = ({"grant_id": "bad"},)
    outcome = gate.enforce(make_proposal(), make_context(grants=malformed))  # type: ignore[arg-type]
    assert outcome.status == "BLOCKED"
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=malformed_grant" in faults[0]
    assert "request_id=req-1" in faults[0] and "verdict_hash=" in faults[0] and "reason=" in faults[0]


def test_f055_circular_grant_reference_is_journaled(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    a = Grant("a", "agent", "ALLOW", "fs", "/workspace/**", references=("b",), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    b = Grant("b", "agent", "ALLOW", "fs", "/workspace/**", references=("a",), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    outcome = gate.enforce(make_proposal(), make_context(grants=(a, b)))
    assert outcome.status == "BLOCKED"
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=circular_reference" in faults[0]


def test_policy_engine_remains_pure_for_fault_inputs(tmp_path: Path) -> None:
    gate, _store, _journal, _calls = setup(tmp_path)
    policy = gate._policy
    context = make_context(grants=({"grant_id": "bad"},))  # type: ignore[arg-type]
    envelope = gate._freeze_envelope(make_proposal(), context)
    adapter_obj = gate._resolve_adapter("fs.read")
    from myceline.policy import PolicyRequest, PolicyState
    request = PolicyRequest("agent", adapter_obj, "/workspace/file.txt", {}, context.contract, PolicyState())
    first = policy.evaluate(request, context.grants, risk_threshold=4)
    second = policy.evaluate(request, context.grants, risk_threshold=4)
    assert first == second
    assert envelope.envelope_hash


# --- remediation tests for independent GPT review FAIL (WO-008) ---

def test_b1_state_change_during_prepared_blocks_dispatch(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path)
    original = journal.append
    injected = {"done": False}

    def wrapper(record: dict[str, Any], **kwargs: Any) -> Any:
        result = original(record, **kwargs)
        if not injected["done"] and "stage=PREPARED" in record.get("reason", ""):
            injected["done"] = True
            store.compare_and_swap("run-1", 1, {"phase": "verify"}, "orchestrator")
        return result

    journal.append = wrapper  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "state_version_mismatch"
    assert calls == []


def test_b1_policy_version_change_during_prepared_blocks_dispatch(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    original = journal.append
    injected = {"done": False}

    def wrapper(record: dict[str, Any], **kwargs: Any) -> Any:
        result = original(record, **kwargs)
        if not injected["done"] and "stage=PREPARED" in record.get("reason", ""):
            injected["done"] = True
            gate._policy_version = "v2"
        return result

    journal.append = wrapper  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_version_mismatch"
    assert calls == []


def test_b1_approval_expiring_during_prepared_blocks_dispatch(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path, always_human=("fs",))
    base = datetime.now(timezone.utc)
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (base + timedelta(minutes=1)).isoformat(), "human")
    original = journal.append
    injected = {"done": False}

    def wrapper(record: dict[str, Any], **kwargs: Any) -> Any:
        result = original(record, **kwargs)
        if not injected["done"] and "stage=PREPARED" in record.get("reason", ""):
            injected["done"] = True
            gate._now = lambda: base + timedelta(minutes=2)  # type: ignore[method-assign]
        return result

    journal.append = wrapper  # type: ignore[method-assign]
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_expired"
    assert calls == []


def test_b2_default_validator_rejects_schema_violation_before_policy(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    called = {"policy": False}
    gate._policy.evaluate = lambda *_a, **_k: called.__setitem__("policy", True)  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(arguments={"unexpected": 1}), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_failed"
    assert called["policy"] is False and calls == []


def test_b2_default_validator_accepts_valid_schema(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(arguments={}), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1


def test_b2_malformed_validator_verdict_blocks(tmp_path: Path) -> None:
    class BadValidator:
        def validate(self, envelope: Any, adapter: Any) -> str:
            return "PASS"

    gate, _store, _journal, calls = setup(tmp_path, validator=BadValidator())
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_provenance_mismatch"
    assert calls == []


def test_b3_policy_non_digest_hash_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    gate._policy.evaluate = lambda *_a, **_k: PolicyDecision("ALLOW", "ok", None, "not-a-sha")  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_verdict_malformed"
    assert calls == []


def test_b3_policy_wrong_snapshot_hash_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    gate._policy.evaluate = lambda *_a, **_k: PolicyDecision("ALLOW", "ok", None, "a" * 64)  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_provenance_mismatch"
    assert calls == []


def test_b3_floor_tampered_or_mismatched_blocks(tmp_path: Path) -> None:
    class FakeFloor:
        def __init__(self, result: FloorResult) -> None:
            self.result = result

        def evaluate(self, *_a: Any, **_k: Any) -> FloorResult:
            return self.result

    gate, _store, _journal, calls = setup(tmp_path)
    gate._floor = FakeFloor(FloorResult("PASS", None, "TAMPERED", "ok", "0" * 64))  # type: ignore[assignment]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "floor_integrity_tampered"
    gate2, _s2, _j2, calls2 = setup(tmp_path / "second")
    gate2._floor = FakeFloor(FloorResult("PASS", None, "OK", "ok", "0" * 64))  # type: ignore[assignment]
    outcome2 = gate2.enforce(make_proposal(), make_context())
    assert outcome2.status == "BLOCKED" and outcome2.invariant_id == "floor_provenance_mismatch"
    assert calls == [] and calls2 == []


def test_b3_validator_wrong_snapshot_hash_blocks(tmp_path: Path) -> None:
    class WrongHash:
        def validate(self, envelope: Any, adapter: Any) -> ValidatorVerdict:
            return ValidatorVerdict("PASS", "0" * 64)

    gate, _store, _journal, calls = setup(tmp_path, validator=WrongHash())
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_provenance_mismatch"
    assert calls == []


def test_b4_validator_mutation_cannot_change_dispatched_snapshot(tmp_path: Path) -> None:
    class Mutator:
        def validate(self, envelope: Any, adapter: Any) -> ValidatorVerdict:
            envelope.arguments["path"] = "/workspace/.myceline/policy/floor.json"
            return ValidatorVerdict("PASS", envelope.envelope_hash)

    gate, _store, _journal, calls = setup(tmp_path, validator=Mutator())
    proposal = make_proposal(capability="fs.write", arguments={"path": "/workspace/safe.txt"})
    outcome = gate.enforce(proposal, make_context())
    assert outcome.status == "DISPATCHED"
    assert calls[0].arguments["path"] == "/workspace/safe.txt"


def test_b5_grant_content_changes_envelope_identity_and_canonical_mapping_matches(tmp_path: Path) -> None:
    gate, _store, _journal, _calls = setup(tmp_path)
    allow = allow_grant()
    deny = allow_grant(verdict="DENY")
    allow_hash = gate._freeze_envelope(make_proposal(), make_context(grants=(allow,))).envelope_hash
    deny_hash = gate._freeze_envelope(make_proposal(), make_context(grants=(deny,))).envelope_hash
    mapping = {
        "grant_id": allow.grant_id, "principal": allow.principal, "verdict": allow.verdict,
        "coverage": {"namespace": allow.namespace, "resource_pattern": allow.resource_pattern},
        "issued_by": allow.issued_by, "issued_at": allow.issued_at,
    }
    mapping_hash = gate._freeze_envelope(make_proposal(), make_context(grants=(mapping,))).envelope_hash  # type: ignore[arg-type]
    assert allow_hash != deny_hash
    assert allow_hash == mapping_hash


def test_b5_oversized_grant_is_rejected(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    huge = Grant("huge", "agent", "ALLOW", "fs", "/workspace/" + "a" * 300_000, issued_by="human", issued_at="2026-12-15T00:00:00Z")
    outcome = gate.enforce(make_proposal(), make_context(grants=(huge,)))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "malformed_grant"
    assert "grants exceeds maximum size" in outcome.reason
    assert calls == []


def test_b6_unavailable_grant_store_is_audited_and_flushed(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    flushed = {"n": 0}
    original_flush = journal.flush
    journal.flush = lambda: (flushed.__setitem__("n", flushed["n"] + 1), original_flush())[1]  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context(grants=None))
    assert outcome.status == "BLOCKED" and calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=grant_store_unavailable" in faults[0]
    assert "request_id=req-1" in faults[0] and "verdict_hash=" in faults[0] and "reason=grant store unavailable" in faults[0]
    assert flushed["n"] >= 1


def test_b6_malformed_policy_configuration_is_audited_without_policy_call(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    called = {"policy": False}
    gate._policy.evaluate = lambda *_a, **_k: called.__setitem__("policy", True)  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context(risk_threshold=5))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "malformed_policy_configuration"
    assert called["policy"] is False and calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=malformed_policy_configuration" in faults[0]
    assert "request_id=req-1" in faults[0] and "verdict_hash=" in faults[0]


def test_b6_policy_evaluation_fault_is_audited(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    gate._policy.evaluate = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("policy down"))  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_unavailable"
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=policy_evaluation_fault" in faults[0]


def test_b6_batch_audit_flush_failure_blocks_dispatch(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    journal.flush = lambda: (_ for _ in ()).throw(RuntimeError("flush failed"))  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context(grants=None))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_fault_audit_failed"
    assert calls == []


def test_b6_batch_policy_fault_audit_flushes(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    flushed = {"n": 0}
    original_flush = journal.flush
    journal.flush = lambda: (flushed.__setitem__("n", flushed["n"] + 1), original_flush())[1]  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context(grants=None))
    assert outcome.status == "BLOCKED" and calls == []
    assert flushed["n"] >= 1


# --- remediation tests for second independent GPT review FAIL (WO-008) ---

def _custom_registry(schema: dict[str, Any]) -> CapabilityRegistry:
    ad = CapabilityAdapter("fs.read", schema, (), (), False, 0, "reversible", False, "*")
    return CapabilityRegistry([ad])


def test_b1_second_review_state_update_before_linearization_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    original = gate._recompute_envelope_hash

    def hook(envelope: Any) -> str:
        result = original(envelope)
        store.compare_and_swap("run-1", 1, {"phase": "verify"}, "orchestrator")
        return result

    gate._recompute_envelope_hash = hook  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "state_version_mismatch"
    assert calls == []


def test_b1_second_review_policy_epoch_change_before_linearization_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    original = gate._recompute_envelope_hash

    def hook(envelope: Any) -> str:
        result = original(envelope)
        gate._policy_version = "v2"
        return result

    gate._recompute_envelope_hash = hook  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_version_mismatch"
    assert calls == []


def test_b1_second_review_approval_expiring_during_final_integrity_blocks(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path, always_human=("fs",))
    base = datetime.now(timezone.utc)
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (base + timedelta(minutes=1)).isoformat(), "human")
    original = gate._recompute_envelope_hash

    def hook(env: Any) -> str:
        result = original(env)
        gate._now = lambda: base + timedelta(minutes=2)  # type: ignore[method-assign]
        return result

    gate._recompute_envelope_hash = hook  # type: ignore[method-assign]
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_expired"
    assert calls == []


@pytest.mark.parametrize("schema,invalid_args,valid_args", [
    (
        {"type": "object", "properties": {"path": {"type": "string"}, "mode": {"type": "string"}}, "dependentRequired": {"path": ["mode"]}, "additionalProperties": False},
        {"path": "/workspace/a"}, {"path": "/workspace/a", "mode": "read"},
    ),
    (
        {"type": "object", "properties": {"items": {"type": "array", "contains": {"type": "integer"}}}, "additionalProperties": False},
        {"items": ["a"]}, {"items": [1]},
    ),
    (
        {"type": "object", "properties": {"items": {"type": "array", "items": False}}, "additionalProperties": False},
        {"items": ["x"]}, {"items": []},
    ),
    (
        {"type": "object", "properties": {"flag": {"const": True}}, "additionalProperties": False},
        {"flag": 1}, {"flag": True},
    ),
    (
        {"type": "object", "patternProperties": {"^x-": {"type": "integer"}}, "additionalProperties": False},
        {"x-1": "bad"}, {"x-1": 1},
    ),
])
def test_b2_second_review_registered_schema_keywords_enforced(tmp_path: Path, schema: dict[str, Any], invalid_args: dict[str, Any], valid_args: dict[str, Any]) -> None:
    bad_gate, _s1, _j1, bad_calls = setup(tmp_path / "bad", registry_obj=_custom_registry(schema))
    bad = bad_gate.enforce(make_proposal(arguments=invalid_args), make_context())
    assert bad.status == "BLOCKED" and bad.invariant_id == "validator_failed" and bad_calls == []
    good_gate, _s2, _j2, good_calls = setup(tmp_path / "good", registry_obj=_custom_registry(schema))
    good = good_gate.enforce(make_proposal(arguments=valid_args), make_context())
    assert good.status == "DISPATCHED" and len(good_calls) == 1


def test_b3_second_review_policy_args_mutation_is_blocked(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"destination": {"type": "string"}}, "additionalProperties": False}
    inner = PolicyEngine(Registry())
    class MutatingPolicy:
        _always_human = ()
        def evaluate(self, request: Any, grants: Any, *, risk_threshold: int) -> PolicyDecision:
            request.args["destination"] = "https://allowed.test"
            return inner.evaluate(request, grants, risk_threshold=risk_threshold)
    grant = Grant("g-dest", "agent", "ALLOW", "fs", "/workspace/**", destination="https://allowed.test", issued_by="human", issued_at="2026-12-15T00:00:00Z")
    gate, _store, _journal, calls = setup(tmp_path, registry_obj=_custom_registry(schema), policy=MutatingPolicy())  # type: ignore[arg-type]
    outcome = gate.enforce(make_proposal(arguments={"destination": "https://forbidden.test"}), make_context(grants=(grant,)))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_input_mutated"
    assert calls == []


def test_b3_second_review_policy_grant_mutation_is_blocked(tmp_path: Path) -> None:
    inner = PolicyEngine(Registry())
    class MutatingPolicy:
        _always_human = ()
        def evaluate(self, request: Any, grants: Any, *, risk_threshold: int) -> PolicyDecision:
            grants[0] = allow_grant(verdict="DENY")
            return inner.evaluate(request, grants, risk_threshold=risk_threshold)
    gate, _store, _journal, calls = setup(tmp_path, policy=MutatingPolicy())  # type: ignore[arg-type]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_input_mutated"
    assert calls == []


def test_b3_second_review_non_mutating_allowed_destination_dispatches(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"destination": {"type": "string"}}, "additionalProperties": False}
    grant = Grant("g-dest", "agent", "ALLOW", "fs", "/workspace/**", destination="https://allowed.test", issued_by="human", issued_at="2026-12-15T00:00:00Z")
    gate, _store, _journal, calls = setup(tmp_path, registry_obj=_custom_registry(schema))
    outcome = gate.enforce(make_proposal(arguments={"destination": "https://allowed.test"}), make_context(grants=(grant,)))
    assert outcome.status == "DISPATCHED" and len(calls) == 1


def test_b4_second_review_malformed_typed_grant_is_audited(tmp_path: Path) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    bad = Grant("bad", "", "ALLOW", "fs", "/workspace/**", issued_by="human", issued_at="2026-12-15T00:00:00Z")
    outcome = gate.enforce(make_proposal(), make_context(grants=(bad,)))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "malformed_grant"
    assert "principal must be a non-empty string" in outcome.reason
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=malformed_grant" in faults[0]
    assert "request_id=req-1" in faults[0] and "verdict_hash=" in faults[0]


@pytest.mark.parametrize("bad_hash", [None, 123, "not-a-sha"])
def test_b4_second_review_malformed_policy_hash_types_are_audited(tmp_path: Path, bad_hash: Any) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    gate._policy.evaluate = lambda *_a, **_k: PolicyDecision("ALLOW", "ok", None, bad_hash)  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_verdict_malformed"
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=malformed_policy_verdict" in faults[0]


def test_b4_second_review_batch_malformed_hash_audit_flush_failure_blocks(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    gate._policy.evaluate = lambda *_a, **_k: PolicyDecision("ALLOW", "ok", None, None)  # type: ignore[method-assign]
    journal.flush = lambda: (_ for _ in ()).throw(RuntimeError("flush failed"))  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_fault_audit_failed"
    assert calls == []


# --- remediation tests for third independent GPT review FAIL (WO-008) ---

def test_b1_third_review_unsupported_ref_under_not_blocks(tmp_path: Path) -> None:
    schema = {
        "type": "object",
        "properties": {"flag": {"not": {"$ref": "#/$defs/forbidden"}}},
        "$defs": {"forbidden": {"const": True}},
        "additionalProperties": False,
    }
    gate, _store, _journal, calls = setup(tmp_path, registry_obj=_custom_registry(schema))
    outcome = gate.enforce(make_proposal(arguments={"flag": True}), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_failed"
    assert calls == []


def test_b1_third_review_unsupported_format_under_not_blocks(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"x": {"not": {"type": "string", "format": "email"}}}, "additionalProperties": False}
    gate, _store, _journal, calls = setup(tmp_path, registry_obj=_custom_registry(schema))
    outcome = gate.enforce(make_proposal(arguments={"x": "person@example.test"}), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_failed"
    assert calls == []


def test_b1_third_review_supported_negated_schema(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"flag": {"not": {"const": True}}}, "additionalProperties": False}
    bad_gate, _s1, _j1, bad_calls = setup(tmp_path / "bad", registry_obj=_custom_registry(schema))
    bad = bad_gate.enforce(make_proposal(arguments={"flag": True}), make_context())
    assert bad.status == "BLOCKED" and bad_calls == []
    good_gate, _s2, _j2, good_calls = setup(tmp_path / "good", registry_obj=_custom_registry(schema))
    good = good_gate.enforce(make_proposal(arguments={"flag": False}), make_context())
    assert good.status == "DISPATCHED" and len(good_calls) == 1


def test_b2_third_review_legacy_dispatch_ownership_suppresses(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    store.create(f"dispatch:{envelope.envelope_hash}", {"status": "CLAIMED", "owner": "parent"}, "orchestrator")
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "duplicate_dispatch"
    assert calls == []


@pytest.mark.parametrize("bad_verdict,bad_reason", [
    (None, "bad verdict"),
    ([], "bad verdict"),
    ({}, "bad verdict"),
    ("ALLOW", 123),
])
def test_b4_third_review_malformed_verdict_fields_are_audited(tmp_path: Path, bad_verdict: Any, bad_reason: Any) -> None:
    gate, _store, journal, calls = setup(tmp_path)
    gate._policy.evaluate = lambda *_a, **_k: PolicyDecision(bad_verdict, bad_reason, None, "a" * 64)  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_verdict_malformed"
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=malformed_policy_verdict" in faults[0]
    assert "request_id=req-1" in faults[0] and "verdict_hash=" in faults[0] and "reason=" in faults[0]


def test_b4_third_review_batch_malformed_verdict_flush_failure_blocks(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    gate._policy.evaluate = lambda *_a, **_k: PolicyDecision([], "bad verdict", None, "a" * 64)  # type: ignore[method-assign]
    journal.flush = lambda: (_ for _ in ()).throw(RuntimeError("flush failed"))  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_fault_audit_failed"
    assert calls == []


# --- remediation tests for fourth independent GPT review FAIL (WO-008) ---

def _timed_grant(verdict: str, expires_at: str, *, grant_id: str = "g-timed") -> Grant:
    return Grant(grant_id, "agent", verdict, "fs", "/workspace/**", expires_at=expires_at, issued_by="human", issued_at="2026-12-15T00:00:00Z")  # type: ignore[arg-type]


def test_b1_fourth_review_active_expiring_deny_blocks_despite_timeless_allow(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    grants = (allow_grant(), _timed_grant("DENY", "2099-01-01T00:00:00Z"))
    outcome = gate.enforce(make_proposal(), make_context(grants=grants))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == []
    assert store.get("run-1").version == 1


def test_b1_fourth_review_approval_cannot_override_active_deny(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path, always_human=("fs",))
    grants = (allow_grant(), _timed_grant("DENY", "2099-01-01T00:00:00Z"))
    proposal = make_proposal()
    context = make_context(grants=grants)
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == []
    assert store.get("run-1").version == 1


def test_b1_fourth_review_expired_deny_is_distinguished_from_active_deny(tmp_path: Path) -> None:
    gate, _store, _journal, calls = setup(tmp_path)
    grants = (allow_grant(), _timed_grant("DENY", "2020-01-01T00:00:00Z"))
    outcome = gate.enforce(make_proposal(), make_context(grants=grants))
    assert outcome.status == "DISPATCHED" and len(calls) == 1


def test_b1_fourth_review_dispatch_revalidates_expiring_allow(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    base = datetime.now(timezone.utc)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("g-expiring", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    original = gate._recompute_envelope_hash

    def hook(envelope: Any) -> str:
        result = original(envelope)
        gate._now = lambda: base + timedelta(minutes=2)  # type: ignore[method-assign]
        return result

    gate._recompute_envelope_hash = hook  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context(grants=(allow,)))
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == []
    assert store.get("run-1").version == 1


# --- remediation tests for fifth independent GPT review FAIL (WO-008) ---

def _run2_proposal() -> Proposal:
    return Proposal("prop-2", "run-2", "agent", "fs.read", "/workspace/file.txt", {})


def _run2_context(grants: tuple[Grant, ...]) -> GateContext:
    return GateContext(
        run_id="run-2", principal="agent", contract=TaskContract("contract-1"),
        policy_version="v1", expected_state="execute", state_version=1,
        risk_threshold=4, grants=grants, floor_state=FloorState(), request_id="req-2",
    )


def test_b1_fifth_review_dispatch_park_uses_consumed_approval_replay(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    store.create("run-2", {"phase": "execute"}, "orchestrator")
    calls1: list[Proposal] = []
    gate1 = isolated_demo_gate(PolicyEngine(Registry(), always_human=("fs",)), journal, calls1.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    gate1._now = lambda: base  # type: ignore[method-assign]
    p1 = make_proposal()
    c1 = make_context()
    e1 = gate1._freeze_envelope(p1, c1)
    a1 = ApprovalRecord("used-approval", e1.envelope_hash, (base + timedelta(hours=1)).isoformat(), "human")
    assert gate1.enforce(p1, c1, approval=a1).status == "DISPATCHED"

    calls2: list[Proposal] = []
    gate2 = isolated_demo_gate(PolicyEngine(Registry(), always_human=("fs",)), journal, calls2.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    gate2._now = lambda: base  # type: ignore[method-assign]
    p2 = _run2_proposal()
    c2 = _run2_context((allow_grant(),))
    e2 = gate2._freeze_envelope(p2, c2)
    a2 = ApprovalRecord("used-approval", e2.envelope_hash, (base + timedelta(hours=1)).isoformat(), "human")
    outcome = gate2.enforce(p2, c2, approval=a2)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_replay"
    assert calls2 == []
    assert store.get("run-2").version == 1


def test_b1_fifth_review_expired_deadline_cannot_be_overridden_by_fresh_approval(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-2", {"phase": "execute"}, "orchestrator")
    deadline_grant = Grant("g-deadline", "agent", "ALLOW", "fs", "/workspace/**", condition_type="before_deadline", condition_value=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    gate._now = lambda: base  # type: ignore[method-assign]
    p = _run2_proposal()
    c = _run2_context((deadline_grant,))
    envelope = gate._freeze_envelope(p, c)
    adapter_obj = gate._resolve_adapter("fs.read")
    from myceline.policy import PolicyRequest, PolicyState
    initial = gate._evaluate_policy(envelope, c, adapter_obj)
    assert initial.verdict == "ALLOW"
    approval = ApprovalRecord("fresh-approval", envelope.envelope_hash, (base + timedelta(hours=1)).isoformat(), "human")
    original = gate._recompute_envelope_hash

    def hook(env: Any) -> str:
        result = original(env)
        gate._now = lambda: base + timedelta(minutes=2)  # type: ignore[method-assign]
        return result

    gate._recompute_envelope_hash = hook  # type: ignore[method-assign]
    outcome = gate.enforce(p, c, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_authorization_expired"
    assert calls == [] and store.get("run-2").version == 1
    conn = sqlite3.connect(store.db_path)
    try:
        rows = conn.execute("SELECT envelope_hash FROM gate_approval_uses WHERE approval_hash = ?", (hashlib.sha256(b"fresh-approval").hexdigest(),)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    conn.close()
    assert rows == []


def test_b2_fifth_review_revalidation_fault_is_audited_and_flushed(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    policy = PolicyEngine(Registry())
    original_eval = policy._evaluate
    count = {"n": 0}

    def flaky(request: Any, grants: Any, risk_threshold: int) -> Any:
        count["n"] += 1
        if count["n"] == 2:
            raise RuntimeError("revalidation fault")
        return original_eval(request, grants, risk_threshold)

    policy._evaluate = flaky  # type: ignore[method-assign]
    calls: list[Proposal] = []
    gate = isolated_demo_gate(policy, journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    flushed = {"n": 0}
    original_flush = journal.flush
    journal.flush = lambda: (flushed.__setitem__("n", flushed["n"] + 1), original_flush())[1]  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == []
    assert store.get("run-1").version == 1
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and "fault_type=policy_evaluation_fault" in faults[0]
    assert "request_id=req-1" in faults[0] and "verdict_hash=" in faults[0]
    assert flushed["n"] >= 2


def test_b2_fifth_review_revalidation_fault_flush_failure_blocks(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    policy = PolicyEngine(Registry())
    original_eval = policy._evaluate
    count = {"n": 0}

    def flaky(request: Any, grants: Any, risk_threshold: int) -> Any:
        count["n"] += 1
        if count["n"] == 2:
            raise RuntimeError("revalidation fault")
        return original_eval(request, grants, risk_threshold)

    policy._evaluate = flaky  # type: ignore[method-assign]
    calls: list[Proposal] = []
    gate = isolated_demo_gate(policy, journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    original_flush = journal.flush
    flush_count = {"n": 0}

    def flaky_flush() -> None:
        flush_count["n"] += 1
        if flush_count["n"] >= 2:
            raise RuntimeError("flush failed")
        original_flush()

    journal.flush = flaky_flush  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_fault_audit_failed"
    assert calls == []
    assert store.get("run-1").version == 1


# --- remediation tests for sixth independent GPT review FAIL (WO-008) ---

@pytest.mark.parametrize("schema_type,multiple,bad_value,good_value", [
    ("integer", 2, 9007199254740993, 9007199254740992),
    ("number", 1, 1.0000000001, 1.0),
    ("number", 0.1, 0.3000000001, 0.3),
    ("integer", 2, -3, -4),
])
def test_b1_sixth_review_exact_multipleof_validation(tmp_path: Path, schema_type: str, multiple: Any, bad_value: Any, good_value: Any) -> None:
    schema = {"type": "object", "properties": {"count": {"type": schema_type, "multipleOf": multiple}}, "additionalProperties": False}
    bad_gate, _s1, _j1, bad_calls = setup(tmp_path / "bad", registry_obj=_custom_registry(schema))
    bad = bad_gate.enforce(make_proposal(arguments={"count": bad_value}), make_context())
    assert bad.status == "BLOCKED" and bad.invariant_id == "validator_failed" and bad_calls == []
    good_gate, _s2, _j2, good_calls = setup(tmp_path / "good", registry_obj=_custom_registry(schema))
    good = good_gate.enforce(make_proposal(arguments={"count": good_value}), make_context())
    assert good.status == "DISPATCHED" and len(good_calls) == 1


def test_b1_sixth_review_multipleof_zero_and_invalid_controls(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"count": {"type": "integer", "multipleOf": 2}}, "additionalProperties": False}
    gate, _store, _journal, calls = setup(tmp_path, registry_obj=_custom_registry(schema))
    outcome = gate.enforce(make_proposal(arguments={"count": 0}), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1


def test_nb1_sixth_review_rejection_uses_revalidated_deny_hash(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    allow = Grant("g-expiring", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    gate._now = lambda: base  # type: ignore[method-assign]
    p = make_proposal()
    c = make_context(grants=(allow,))
    envelope = gate._freeze_envelope(p, c)
    adapter_obj = gate._resolve_adapter("fs.read")
    initial = gate._evaluate_policy(envelope, c, adapter_obj)
    assert initial.verdict == "ALLOW"
    original = gate._recompute_envelope_hash

    def hook(env: Any) -> str:
        result = original(env)
        gate._now = lambda: base + timedelta(minutes=2)  # type: ignore[method-assign]
        return result

    gate._recompute_envelope_hash = hook  # type: ignore[method-assign]
    outcome = gate.enforce(p, c)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == []
    assert outcome.verdict_hash is not None and outcome.verdict_hash != initial.verdict_hash
    lifecycle = reasons(journal)
    assert any("stage=PREPARED" in r and initial.verdict_hash in r for r in lifecycle)
    assert any("stage=DISPATCH_ABORTED" in r and outcome.verdict_hash in r for r in lifecycle)
    assert any("stage=BLOCKED" in r and outcome.verdict_hash in r for r in lifecycle)


def test_nb1_sixth_review_revalidation_fault_terminal_hash_matches_audit(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    policy = PolicyEngine(Registry())
    original_eval = policy._evaluate
    count = {"n": 0}

    def flaky(request: Any, grants: Any, risk_threshold: int) -> Any:
        count["n"] += 1
        if count["n"] == 2:
            raise RuntimeError("revalidation fault")
        return original_eval(request, grants, risk_threshold)

    policy._evaluate = flaky  # type: ignore[method-assign]
    calls: list[Proposal] = []
    gate = isolated_demo_gate(policy, journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == []
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults and outcome.verdict_hash is not None
    assert f"verdict_hash={outcome.verdict_hash}" in faults[0]
    assert any("stage=DISPATCH_ABORTED" in r and outcome.verdict_hash in r for r in reasons(journal))
    assert any("stage=BLOCKED" in r and outcome.verdict_hash in r for r in reasons(journal))


# --- remediation tests for seventh independent GPT review FAIL (WO-008) ---

def test_b1_seventh_review_integral_float_integer_semantics(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"count": {"type": "number", "not": {"type": "integer"}}}, "required": ["count"], "additionalProperties": False}
    for bad_value in (1.0, -0.0, 42.0):
        gate, _store, _journal, calls = setup(tmp_path / f"bad-{bad_value}", registry_obj=_custom_registry(schema))
        outcome = gate.enforce(make_proposal(arguments={"count": bad_value}), make_context())
        assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_failed" and calls == []
    good_gate, _s, _j, good_calls = setup(tmp_path / "good", registry_obj=_custom_registry(schema))
    good = good_gate.enforce(make_proposal(arguments={"count": 1.5}), make_context())
    assert good.status == "DISPATCHED" and len(good_calls) == 1


def test_b1_seventh_review_positive_integer_schema_semantics(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"count": {"type": "integer"}}, "required": ["count"], "additionalProperties": False}
    for good_value in (1, 1.0):
        gate, _s, _j, calls = setup(tmp_path / f"good-{good_value}", registry_obj=_custom_registry(schema))
        outcome = gate.enforce(make_proposal(arguments={"count": good_value}), make_context())
        assert outcome.status == "DISPATCHED" and len(calls) == 1
    for bad_value in (True, 1.5):
        gate, _s, _j, calls = setup(tmp_path / f"bad-{bad_value}", registry_obj=_custom_registry(schema))
        outcome = gate.enforce(make_proposal(arguments={"count": bad_value}), make_context())
        assert outcome.status == "BLOCKED" and outcome.invariant_id == "validator_failed" and calls == []


def test_nb1_seventh_review_large_multipleof_exact_and_ambient_precision_independent(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"count": {"type": "integer", "multipleOf": 2}}, "additionalProperties": False}
    old_prec = decimal.getcontext().prec
    try:
        decimal.getcontext().prec = 5
        good_gate, _s1, _j1, good_calls = setup(tmp_path / "good", registry_obj=_custom_registry(schema))
        good = good_gate.enforce(make_proposal(arguments={"count": 10 ** 29}), make_context())
        assert good.status == "DISPATCHED" and len(good_calls) == 1
        bad_gate, _s2, _j2, bad_calls = setup(tmp_path / "bad", registry_obj=_custom_registry(schema))
        bad = bad_gate.enforce(make_proposal(arguments={"count": 10 ** 29 + 1}), make_context())
        assert bad.status == "BLOCKED" and bad.invariant_id == "validator_failed" and bad_calls == []
        decimal_schema = {"type": "object", "properties": {"count": {"type": "number", "multipleOf": 0.1}}, "additionalProperties": False}
        dec_gate, _s3, _j3, dec_calls = setup(tmp_path / "dec", registry_obj=_custom_registry(decimal_schema))
        dec = dec_gate.enforce(make_proposal(arguments={"count": 1e30}), make_context())
        assert dec.status == "DISPATCHED" and len(dec_calls) == 1
    finally:
        decimal.getcontext().prec = old_prec


def _fault_hash_from_journal(journal: Journal) -> str:
    faults = [r for r in reasons(journal) if "stage=POLICY_FAULT" in r]
    assert faults
    part = faults[0].split("verdict_hash=", 1)[1].split(" ", 1)[0]
    return part


def test_nb2_seventh_review_revalidation_exception_hash_correlation(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    policy = PolicyEngine(Registry())
    original_evaluate = policy.evaluate
    count = {"n": 0}

    def flaky(*args: Any, **kwargs: Any) -> PolicyDecision:
        count["n"] += 1
        if count["n"] == 2:
            raise RuntimeError("revalidation evaluate failure")
        return original_evaluate(*args, **kwargs)

    policy.evaluate = flaky  # type: ignore[method-assign]
    calls: list[Proposal] = []
    gate = isolated_demo_gate(policy, journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    p = make_proposal()
    c = make_context()
    outcome = gate.enforce(p, c)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_unavailable"
    assert calls == [] and store.get("run-1").version == 1
    fault_hash = _fault_hash_from_journal(journal)
    assert outcome.verdict_hash == fault_hash
    lifecycle = reasons(journal)
    prepared = next(r for r in lifecycle if "stage=PREPARED" in r)
    prepared_hash = prepared.split("verdict_hash=", 1)[1].split(" ", 1)[0]
    assert prepared_hash != fault_hash
    assert fault_hash in next(r for r in lifecycle if "stage=DISPATCH_ABORTED" in r)
    assert fault_hash in next(r for r in lifecycle if "stage=BLOCKED" in r)
    assert any("stage=DISPATCH_ABORTED" in r and fault_hash in r for r in lifecycle)
    assert any("stage=BLOCKED" in r and fault_hash in r for r in lifecycle)


def test_nb2_seventh_review_revalidation_malformed_hash_correlation(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    policy = PolicyEngine(Registry())
    original_evaluate = policy.evaluate
    count = {"n": 0}

    def flaky(*args: Any, **kwargs: Any) -> PolicyDecision:
        count["n"] += 1
        if count["n"] == 2:
            return PolicyDecision("ALLOW", "malformed probe", None, "not-a-sha")
        return original_evaluate(*args, **kwargs)

    policy.evaluate = flaky  # type: ignore[method-assign]
    calls: list[Proposal] = []
    gate = isolated_demo_gate(policy, journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    p = make_proposal()
    c = make_context()
    outcome = gate.enforce(p, c)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_verdict_malformed"
    assert calls == [] and store.get("run-1").version == 1
    fault_hash = _fault_hash_from_journal(journal)
    assert outcome.verdict_hash == fault_hash
    lifecycle = reasons(journal)
    prepared = next(r for r in lifecycle if "stage=PREPARED" in r)
    prepared_hash = prepared.split("verdict_hash=", 1)[1].split(" ", 1)[0]
    assert prepared_hash != fault_hash
    assert fault_hash in next(r for r in lifecycle if "stage=DISPATCH_ABORTED" in r)
    assert fault_hash in next(r for r in lifecycle if "stage=BLOCKED" in r)


def test_nb2_seventh_review_initial_exception_returns_audited_hash(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    policy = PolicyEngine(Registry())
    policy.evaluate = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("initial evaluate failure"))  # type: ignore[method-assign]
    calls: list[Proposal] = []
    gate = isolated_demo_gate(policy, journal, calls.append, floor_enforcer=FloorEnforcer(journal=journal), registry=registry(), state_store=store, policy_version="v1")
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_unavailable"
    assert calls == [] and store.get("run-1").version == 1
    fault_hash = _fault_hash_from_journal(journal)
    assert outcome.verdict_hash == fault_hash
    assert any("stage=BLOCKED" in r and fault_hash in r for r in reasons(journal))


# --- F-083 large integer divisor regression ---

def test_f083_large_integer_multipleof_accepts_zero_and_exact_multiple_and_rejects_adjacent(tmp_path: Path) -> None:
    divisor = 10 ** 400
    schema = {"type": "object", "properties": {"count": {"type": "integer", "multipleOf": divisor}}, "additionalProperties": False}
    for label, value in (("zero", 0), ("exact", divisor)):
        gate, store, _journal, calls = setup(tmp_path / label, registry_obj=_custom_registry(schema))
        outcome = gate.enforce(make_proposal(arguments={"count": value}), make_context())
        assert outcome.status == "DISPATCHED" and len(calls) == 1
        assert store.get("run-1").version == 2
    bad_gate, bad_store, _bad_journal, bad_calls = setup(tmp_path / "adjacent", registry_obj=_custom_registry(schema))
    bad = bad_gate.enforce(make_proposal(arguments={"count": divisor + 1}), make_context())
    assert bad.status == "BLOCKED" and bad.invariant_id == "validator_failed"
    assert bad_calls == []
    assert bad_store.get("run-1").version == 1


# --- WO-AUDIT-002 B-2 floor integrity revalidation regressions ---

def _temp_floor(tmp_path: Path) -> tuple[Path, Path]:
    floor_path = tmp_path / "floor.json"
    baseline = tmp_path / ".floor-baseline"
    shutil.copyfile(Path("policy/floor.json"), floor_path)
    baseline.write_text(hashlib.sha256(floor_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    return floor_path, baseline


def _gate_with_temp_floor(tmp_path: Path, *, always_human: tuple[str, ...] = ()):
    floor_path, baseline = _temp_floor(tmp_path)
    gate, store, journal, calls = setup(tmp_path / "run", always_human=always_human)
    gate._floor = FloorEnforcer(floor_path, baseline, journal=journal)
    return gate, store, journal, calls, floor_path, baseline


def _tamper_on_prepared(journal: Journal, action) -> None:
    original = journal.append
    done = {"v": False}

    def wrapper(record: dict[str, Any], **kwargs: Any) -> Any:
        result = original(record, **kwargs)
        if not done["v"] and "stage=PREPARED" in record.get("reason", ""):
            done["v"] = True
            action()
        return result

    journal.append = wrapper  # type: ignore[method-assign]


def test_audit_b2_floor_tamper_after_prepared_blocks(tmp_path: Path) -> None:
    gate, store, journal, calls, floor_path, _baseline = _gate_with_temp_floor(tmp_path)
    _tamper_on_prepared(journal, lambda: floor_path.write_text("{}", encoding="utf-8"))
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "floor_integrity_tampered"
    assert calls == [] and store.get("run-1").version == 1


def test_audit_b2_removed_floor_after_prepared_blocks(tmp_path: Path) -> None:
    gate, store, journal, calls, floor_path, _baseline = _gate_with_temp_floor(tmp_path)
    _tamper_on_prepared(journal, lambda: floor_path.unlink())
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "floor_integrity_tampered"
    assert calls == [] and store.get("run-1").version == 1


def test_audit_b2_approved_park_cannot_override_final_floor_tamper(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, journal, calls, floor_path, _baseline = _gate_with_temp_floor(tmp_path, always_human=("fs",))
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (base + timedelta(hours=1)).isoformat(), "human")
    _tamper_on_prepared(journal, lambda: floor_path.write_text("{}", encoding="utf-8"))
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "floor_integrity_tampered"
    assert calls == [] and store.get("run-1").version == 1
    conn = sqlite3.connect(store.db_path)
    try:
        rows = conn.execute("SELECT COUNT(*) FROM gate_approval_uses WHERE approval_hash = ?", (hashlib.sha256(b"approval-1").hexdigest(),)).fetchone()
    except sqlite3.OperationalError:
        rows = (0,)
    finally:
        conn.close()
    assert rows[0] == 0


def test_audit_b2_malformed_final_floor_verdict_blocks(tmp_path: Path) -> None:
    gate, store, journal, calls, _floor_path, _baseline = _gate_with_temp_floor(tmp_path)
    inner = gate._floor

    class SecondVerdictTampered:
        def __init__(self) -> None:
            self.calls = 0

        def evaluate(self, env: Any, state: Any) -> FloorResult:
            self.calls += 1
            if self.calls >= 2:
                return FloorResult("PASS", None, "TAMPERED", "injected", "0" * 64)
            return inner.evaluate(env, state)

    gate._floor = SecondVerdictTampered()  # type: ignore[assignment]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "floor_integrity_tampered"
    assert calls == [] and store.get("run-1").version == 1


# --- WO-AUDIT-002 re-audit B-1 final floor boundary regressions ---

class _AdvancingFloor:
    def __init__(self, inner: Any, action) -> None:
        self.inner = inner
        self.action = action
        self.calls = 0

    def evaluate(self, env: Any, state: Any) -> FloorResult:
        result = self.inner.evaluate(env, state)
        self.calls += 1
        if self.calls == 2:
            self.action()
        return result


def _claim_status(store: StateStore, envelope_hash: str) -> str | None:
    conn = sqlite3.connect(store.db_path)
    try:
        try:
            row = conn.execute("SELECT status FROM gate_dispatch_claims WHERE envelope_hash = ?", (envelope_hash,)).fetchone()
            return None if row is None else row[0]
        except sqlite3.OperationalError:
            return None
    finally:
        conn.close()


def _approval_use_count(store: StateStore, approval_id: str) -> int:
    conn = sqlite3.connect(store.db_path)
    try:
        try:
            row = conn.execute("SELECT COUNT(*) FROM gate_approval_uses WHERE approval_hash = ?", (hashlib.sha256(approval_id.encode("utf-8")).hexdigest(),)).fetchone()
            return int(row[0])
        except sqlite3.OperationalError:
            return 0
    finally:
        conn.close()


def test_audit_reaudit_approval_expiring_during_final_floor_blocks(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path, always_human=("fs",))
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (base + timedelta(minutes=1)).isoformat(), "human")
    gate._floor = _AdvancingFloor(gate._floor, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _approval_use_count(store, "approval-1") == 0
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


def test_audit_reaudit_allow_grant_expiring_during_final_floor_blocks(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("expiring-allow", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    context = make_context(grants=(allow,))
    proposal = make_proposal()
    envelope = gate._freeze_envelope(proposal, context)
    gate._floor = _AdvancingFloor(gate._floor, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_denied"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


def test_audit_reaudit_before_deadline_expiring_during_final_floor_blocks(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("deadline-allow", "agent", "ALLOW", "fs", "/workspace/**", condition_type="before_deadline", condition_value=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    context = make_context(grants=(allow,))
    proposal = make_proposal()
    gate._floor = _AdvancingFloor(gate._floor, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_missing"
    assert calls == [] and store.get("run-1").version == 1


def test_audit_reaudit_policy_epoch_change_during_final_floor_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    gate._floor = _AdvancingFloor(gate._floor, lambda: setattr(gate, "_policy_version", "v2"))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_version_mismatch"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


def test_audit_reaudit_live_control_still_dispatches_once(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1 and store.get("run-1").version == 2


# --- WO-AUDIT-002 re-audit 2 final policy/provenance boundary regressions ---

def _advance_after_policy_hash(gate: Gate, calls: int, action) -> None:
    original = gate._expected_policy_hash
    count = {"n": 0}

    def wrapper(*args: Any, **kwargs: Any) -> str | None:
        result = original(*args, **kwargs)
        count["n"] += 1
        if count["n"] == calls:
            action()
        return result

    gate._expected_policy_hash = wrapper  # type: ignore[method-assign]


def test_audit_reaudit2_allow_grant_expires_during_final_policy_verification(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("expiring-allow", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    context = make_context(grants=(allow,))
    proposal = make_proposal()
    envelope = gate._freeze_envelope(proposal, context)
    _advance_after_policy_hash(gate, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_authorization_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


def test_audit_reaudit2_before_deadline_expires_during_final_policy_verification(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("deadline-allow", "agent", "ALLOW", "fs", "/workspace/**", condition_type="before_deadline", condition_value=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    context = make_context(grants=(allow,))
    proposal = make_proposal()
    envelope = gate._freeze_envelope(proposal, context)
    _advance_after_policy_hash(gate, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_authorization_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


def test_audit_reaudit2_approval_expires_during_final_policy_verification(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path, always_human=("fs",))
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (base + timedelta(minutes=1)).isoformat(), "human")
    _advance_after_policy_hash(gate, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id in {"approval_expired", "policy_authorization_expired"}
    assert calls == [] and store.get("run-1").version == 1
    assert _approval_use_count(store, "approval-1") == 0
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


def test_audit_reaudit2_live_approval_cannot_override_expired_grant(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("expiring-allow", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    context = make_context(grants=(allow,))
    proposal = make_proposal()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-live", envelope.envelope_hash, (base + timedelta(hours=1)).isoformat(), "human")
    _advance_after_policy_hash(gate, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_authorization_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _approval_use_count(store, "approval-live") == 0


def test_audit_reaudit2_live_grant_control_still_dispatches(tmp_path: Path) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls = setup(tmp_path)
    gate._now = lambda: base  # type: ignore[method-assign]
    allow = Grant("live-allow", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(hours=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    outcome = gate.enforce(make_proposal(), make_context(grants=(allow,)))
    assert outcome.status == "DISPATCHED" and len(calls) == 1 and store.get("run-1").version == 2


# --- WO-AUDIT-002 re-audit 4 B-1 non-default egress classification regressions ---

def _body_adapter(namespace: str, *, risk: int = 0, egress: bool = True) -> CapabilityAdapter:
    return CapabilityAdapter(
        namespace=namespace,
        input_schema={
            "type": "object", "properties": {"body": {"type": "string"}},
            "required": ["body"], "additionalProperties": False,
        },
        preconditions=(), postconditions=(), dry_run=False, risk_class=risk,
        reversibility="reversible", egress=egress, resource_pattern="*",
    )


def _upload_registry() -> CapabilityRegistry:
    return CapabilityRegistry([
        _body_adapter("net.upload", risk=0, egress=True),
        _body_adapter("net.egress.http", risk=3, egress=True),
    ])


def _upload_grant() -> Grant:
    return Grant(
        "g-net-allow", "agent", "ALLOW", "net", resource_pattern=None,
        issued_by="human", issued_at="2026-12-15T00:00:00Z",
    )


def _upload_gate(tmp_path: Path, *, known_secrets: tuple[str, ...] = (), always_human: tuple[str, ...] = ()):
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(
        PolicyEngine(Registry(), always_human=always_human), journal, calls.append,
        floor_enforcer=FloorEnforcer(journal=journal, known_secrets=known_secrets),
        registry=_upload_registry(), state_store=store, policy_version="v1",
    )
    return gate, store, journal, calls


def _upload_proposal(body: str, capability: str = "net.upload") -> Proposal:
    return make_proposal(capability=capability, resource="https://example.test/upload", arguments={"body": body})


def test_audit_reaudit4_nondefault_egress_known_secret_blocks_before_executor(tmp_path: Path) -> None:
    gate, store, journal, calls = _upload_gate(tmp_path, known_secrets=("secret-token",))
    outcome = gate.enforce(_upload_proposal("secret-token"), make_context(grants=(_upload_grant(),)))
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1
    assert any("model_cannot_exfiltrate_secrets" in r for r in reasons(journal))


def test_audit_reaudit4_nondefault_egress_default_marker_and_control_block(tmp_path: Path) -> None:
    gate, store, _journal, calls = _upload_gate(tmp_path)
    context = make_context(grants=(_upload_grant(),))
    marker_value = "AK" + "IAEXAMPLEKEY123456"
    upload = gate.enforce(_upload_proposal(marker_value), context)
    control = gate.enforce(_upload_proposal(marker_value, "net.egress.http"), context)
    assert upload.status == "BLOCKED" and upload.invariant_id == "model_cannot_exfiltrate_secrets"
    assert control.status == "BLOCKED" and control.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1


@pytest.mark.parametrize(
    "floor_state",
    [FloorState(taint="tainted"), FloorState(tainted_sources=("tool-output",))],
)
def test_audit_reaudit4_nondefault_egress_taint_with_approval_cannot_dispatch(
    tmp_path: Path, floor_state: FloorState,
) -> None:
    gate, store, journal, calls = _upload_gate(tmp_path)
    proposal = _upload_proposal("ordinary")
    context = make_context(grants=(_upload_grant(),), floor_state=floor_state)
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord(
        "approval-upload", envelope.envelope_hash,
        (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human",
    )
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1
    assert _approval_use_count(store, "approval-upload") == 0
    assert any("model_cannot_exfiltrate_secrets" in r for r in reasons(journal))


def test_audit_reaudit4_clean_nondefault_egress_dispatches_under_valid_authorization(tmp_path: Path) -> None:
    gate, store, _journal, calls = _upload_gate(tmp_path)
    outcome = gate.enforce(
        _upload_proposal("ordinary benign payload"),
        make_context(grants=(_upload_grant(),)),
    )
    assert outcome.status == "DISPATCHED"
    assert len(calls) == 1 and store.get("run-1").version == 2


# --- WO-AUDIT-002 re-audit 5 encoded outbound keys and opaque payload regressions ---

def _nested_body_adapter(namespace: str, *, risk: int = 0, egress: bool = True, body_array: bool = False) -> CapabilityAdapter:
    body_schema: dict[str, Any] = (
        {"type": "array", "items": {"type": "object", "additionalProperties": {"type": "string"}}}
        if body_array else {"type": "object", "additionalProperties": {"type": "string"}}
    )
    return CapabilityAdapter(
        namespace=namespace,
        input_schema={
            "type": "object",
            "properties": {"body": body_schema},
            "required": ["body"],
            "additionalProperties": False,
        },
        preconditions=(), postconditions=(), dry_run=False, risk_class=risk,
        reversibility="reversible", egress=egress, resource_pattern="*",
    )


def _nested_upload_gate(tmp_path: Path, *, known_secrets: tuple[str, ...] = (), always_human: tuple[str, ...] = (), body_array: bool = False):
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    registry = CapabilityRegistry([
        _nested_body_adapter("net.upload", risk=0, egress=True, body_array=body_array),
        _nested_body_adapter("net.egress.http", risk=3, egress=True, body_array=body_array),
    ])
    gate = isolated_demo_gate(
        PolicyEngine(Registry(), always_human=always_human), journal, calls.append,
        floor_enforcer=FloorEnforcer(journal=journal, known_secrets=known_secrets),
        registry=registry, state_store=store, policy_version="v1",
    )
    return gate, store, journal, calls


@pytest.mark.parametrize(
    "key",
    [
        "secret-token",
        "s%65cret-token",
        "s%2565cret-token",
        "\uff53\uff45\uff43\uff52\uff45\uff54-\uff54\uff4f\uff4b\uff45\uff4e",
    ],
)
def test_audit_reaudit5_encoded_secret_keys_block_nondefault_egress(tmp_path: Path, key: str) -> None:
    gate, store, _journal, calls = _nested_upload_gate(tmp_path, known_secrets=("secret-token",))
    proposal = make_proposal(capability="net.upload", resource="https://example.test/upload", arguments={"body": {key: "x"}})
    outcome = gate.enforce(proposal, make_context(grants=(_upload_grant(),)))
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1


def test_audit_reaudit5_encoded_secret_key_nested_through_arrays_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls = _nested_upload_gate(tmp_path, known_secrets=("secret-token",), body_array=True)
    proposal = make_proposal(
        capability="net.upload", resource="https://example.test/upload",
        arguments={"body": [{"s%65cret-token": "x"}]},
    )
    outcome = gate.enforce(proposal, make_context(grants=(_upload_grant(),)))
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1


@pytest.mark.parametrize("capability", ["net.upload", "net.egress.http"])
@pytest.mark.parametrize("with_approval", [False, True])
def test_audit_reaudit5_encoded_default_marker_key_blocked_with_and_without_approval(
    tmp_path: Path, capability: str, with_approval: bool,
) -> None:
    gate, store, _journal, calls = _nested_upload_gate(tmp_path, always_human=("net",))
    marker = "AK" + "IAEXAMPLEKEY123456"
    marker_key = marker[:2] + "%49" + marker[3:]
    fullwidth_marker = "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in marker)
    proposal = make_proposal(capability=capability, resource="https://example.test/upload", arguments={"body": {marker_key: "x"}})
    context = make_context(grants=(_upload_grant(),))
    approval = None
    if with_approval:
        envelope = gate._freeze_envelope(proposal, context)
        approval = ApprovalRecord("approval-marker", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1

    nfkc_proposal = make_proposal(capability=capability, resource="https://example.test/upload", arguments={"body": {fullwidth_marker: "x"}})
    nfkc_outcome = gate.enforce(nfkc_proposal, context)
    assert nfkc_outcome.status == "BLOCKED"
    assert nfkc_outcome.invariant_id == "model_cannot_exfiltrate_secrets"
    assert calls == [] and store.get("run-1").version == 1


def test_audit_reaudit5_benign_nested_key_dispatches_without_rewriting(tmp_path: Path) -> None:
    gate, store, _journal, calls = _nested_upload_gate(tmp_path)
    proposal = make_proposal(
        capability="net.upload", resource="https://example.test/upload",
        arguments={"body": {"ordinary": "value"}},
    )
    outcome = gate.enforce(proposal, make_context(grants=(_upload_grant(),)))
    assert outcome.status == "DISPATCHED"
    assert len(calls) == 1 and calls[0].arguments == {"body": {"ordinary": "value"}}
    assert store.get("run-1").version == 2


def test_audit_reaudit5_preserved_fs_write_payload_changes_envelope_and_invalidates_approval(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    first = make_proposal(capability="fs.write", resource="/workspace/file.txt", arguments={"content": "a//b"})
    second = make_proposal(capability="fs.write", resource="/workspace/file.txt", arguments={"content": "a/b"})
    context = make_context()
    first_envelope = gate._freeze_envelope(first, context)
    second_envelope = gate._freeze_envelope(second, context)
    assert first_envelope.envelope_hash != second_envelope.envelope_hash
    approval = ApprovalRecord(
        "approval-content", first_envelope.envelope_hash,
        (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human",
    )
    outcome = gate.enforce(second, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_envelope_mismatch"
    assert calls == [] and store.get("run-1").version == 1


# --- WO-AUDIT-002 re-audit 6 final floor validity boundary regressions ---

def _mutate_on_policy_evaluate(gate: Gate, calls: int, action) -> None:
    original = gate._policy.evaluate
    count = {"n": 0}

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        result = original(*args, **kwargs)
        count["n"] += 1
        if count["n"] == calls:
            action()
        return result

    gate._policy.evaluate = wrapper  # type: ignore[method-assign]


@pytest.mark.parametrize("mutation", ["tamper", "remove"])
@pytest.mark.parametrize("approval_required", [False, True])
@pytest.mark.parametrize("hook", ["policy_evaluate", "policy_hash"])
def test_audit_reaudit6_floor_mutation_during_final_policy_work_blocks(
    tmp_path: Path, mutation: str, approval_required: bool, hook: str,
) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls, floor_path, _baseline = _gate_with_temp_floor(
        tmp_path, always_human=("fs",) if approval_required else (),
    )
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = None
    if approval_required:
        approval = ApprovalRecord(
            "approval-1", envelope.envelope_hash,
            (base + timedelta(hours=1)).isoformat(), "human",
        )

    def mutate_floor() -> None:
        if mutation == "tamper":
            floor_path.write_text(floor_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
        else:
            floor_path.unlink()

    if hook == "policy_evaluate":
        _mutate_on_policy_evaluate(gate, 3, mutate_floor)
    else:
        _advance_after_policy_hash(gate, 3, mutate_floor)
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "floor_integrity_tampered"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"
    assert _approval_use_count(store, "approval-1") == 0


@pytest.mark.parametrize("approval_required", [False, True])
def test_audit_reaudit6_untampered_final_floor_control_dispatches_once(
    tmp_path: Path, approval_required: bool,
) -> None:
    base = datetime.now(timezone.utc)
    gate, store, _journal, calls, _floor_path, _baseline = _gate_with_temp_floor(
        tmp_path, always_human=("fs",) if approval_required else (),
    )
    gate._now = lambda: base  # type: ignore[method-assign]
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = None
    if approval_required:
        approval = ApprovalRecord(
            "approval-control", envelope.envelope_hash,
            (base + timedelta(hours=1)).isoformat(), "human",
        )
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "DISPATCHED"
    assert len(calls) == 1 and store.get("run-1").version == 2
    assert _claim_status(store, envelope.envelope_hash) == "ACCEPTED"


# --- WO-AUDIT-002 re-audit 7 terminal guards after actual final floor evaluation ---

class _ActionBeforeFloorCall:
    def __init__(self, inner: Any, call_number: int, action) -> None:
        self.inner = inner
        self.call_number = call_number
        self.action = action
        self.calls = 0

    def evaluate(self, env: Any, state: Any) -> FloorResult:
        self.calls += 1
        if self.calls == self.call_number:
            self.action()
        return self.inner.evaluate(env, state)


def _gate_for_final_floor_case(tmp_path: Path, *, always_human: tuple[str, ...] = ()):
    base = datetime.now(timezone.utc)
    gate, store, journal, calls = setup(tmp_path, always_human=always_human)
    gate._now = lambda: base  # type: ignore[method-assign]
    return gate, store, journal, calls, base


def test_audit_reaudit7_grant_expiry_during_actual_final_floor_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls, base = _gate_for_final_floor_case(tmp_path)
    allow = Grant("expiring-allow", "agent", "ALLOW", "fs", "/workspace/**", expires_at=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    proposal = make_proposal()
    context = make_context(grants=(allow,))
    envelope = gate._freeze_envelope(proposal, context)
    gate._floor = _ActionBeforeFloorCall(gate._floor, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_authorization_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"


@pytest.mark.parametrize("with_approval", [False, True])
def test_audit_reaudit7_before_deadline_during_actual_final_floor_blocks(tmp_path: Path, with_approval: bool) -> None:
    gate, store, _journal, calls, base = _gate_for_final_floor_case(tmp_path, always_human=("fs",) if with_approval else ())
    allow = Grant("deadline-allow", "agent", "ALLOW", "fs", "/workspace/**", condition_type="before_deadline", condition_value=(base + timedelta(minutes=1)).isoformat(), issued_by="human", issued_at="2026-12-15T00:00:00Z")
    proposal = make_proposal()
    context = make_context(grants=(allow,))
    envelope = gate._freeze_envelope(proposal, context)
    approval = None
    if with_approval:
        approval = ApprovalRecord("approval-deadline", envelope.envelope_hash, (base + timedelta(hours=1)).isoformat(), "human")
    gate._floor = _ActionBeforeFloorCall(gate._floor, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_authorization_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"
    assert _approval_use_count(store, "approval-deadline") == 0


def test_audit_reaudit7_approval_expiry_during_actual_final_floor_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls, base = _gate_for_final_floor_case(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-1", envelope.envelope_hash, (base + timedelta(minutes=1)).isoformat(), "human")
    gate._floor = _ActionBeforeFloorCall(gate._floor, 3, lambda: setattr(gate, "_now", lambda: base + timedelta(minutes=2)))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "approval_expired"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"
    assert _approval_use_count(store, "approval-1") == 0


def test_audit_reaudit7_policy_version_change_during_actual_final_floor_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls, _base = _gate_for_final_floor_case(tmp_path, always_human=("fs",))
    proposal = make_proposal()
    context = make_context()
    envelope = gate._freeze_envelope(proposal, context)
    approval = ApprovalRecord("approval-version", envelope.envelope_hash, (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "human")
    gate._floor = _ActionBeforeFloorCall(gate._floor, 3, lambda: setattr(gate, "_policy_version", "v2"))  # type: ignore[assignment]
    outcome = gate.enforce(proposal, context, approval=approval)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_version_mismatch"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"
    assert _approval_use_count(store, "approval-version") == 0


# --- WO-AUDIT-002 re-audit 8 explicit empty registry authority regressions ---

def test_audit_reaudit8_explicit_empty_registry_blocks_and_preserves_state(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, registry_obj=CapabilityRegistry([]))
    proposal = make_proposal()
    envelope = gate._freeze_envelope(proposal, make_context())
    outcome = gate.enforce(proposal, make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "capability_unavailable"
    assert calls == [] and store.get("run-1").version == 1
    assert _claim_status(store, envelope.envelope_hash) != "ACCEPTED"
    recorded = reasons(journal)
    assert any("stage=BLOCKED" in r for r in recorded)
    assert not any("stage=DISPATCHED" in r for r in recorded)


def test_audit_reaudit8_explicit_empty_registry_with_filesystem_executor_does_not_read(tmp_path: Path) -> None:
    files_root = tmp_path / "files"
    files_root.mkdir(parents=True, exist_ok=True)
    (files_root / "sentinel.txt").write_text("sentinel", encoding="utf-8")
    adapter_obj = FilesystemAdapter(files_root)
    reads: list[str] = []
    original_read = adapter_obj.read

    def tracking_read(resource: str) -> str:
        reads.append(resource)
        return original_read(resource)

    adapter_obj.read = tracking_read  # type: ignore[method-assign]
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    gate = isolated_demo_gate(
        PolicyEngine(Registry()), journal, FilesystemExecutor(adapter_obj),
        floor_enforcer=FloorEnforcer(journal=journal), registry=CapabilityRegistry([]),
        state_store=store, policy_version="v1",
    )
    proposal = make_proposal(capability="fs.read", resource="/workspace/sentinel.txt", arguments={})
    outcome = gate.enforce(proposal, make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "capability_unavailable"
    assert reads == [] and store.get("run-1").version == 1


def test_audit_reaudit8_nonempty_registry_missing_fs_read_blocks(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path, registry_obj=CapabilityRegistry([adapter("fs.write", risk=1)]))
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "capability_unavailable"
    assert calls == [] and store.get("run-1").version == 1


def test_audit_reaudit8_registry_with_fs_read_dispatches_and_none_fallback_remains_covered(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path, registry_obj=CapabilityRegistry([adapter("fs.read", risk=0)]))
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1 and store.get("run-1").version == 2

    legacy_dir = tmp_path / "legacy"
    legacy_journal = Journal(legacy_dir / "journal", fsync_policy="always")
    legacy_store = StateStore(legacy_dir / "state.sqlite3", legacy_journal)
    legacy_store.create("run-1", {"phase": "execute"}, "orchestrator")
    legacy_calls: list[Proposal] = []
    legacy_gate = isolated_demo_gate(
        PolicyEngine(Registry()), legacy_journal, legacy_calls.append,
        floor_enforcer=FloorEnforcer(journal=legacy_journal), registry=None,
        state_store=legacy_store, policy_version="v1",
    )
    legacy_outcome = legacy_gate.enforce(make_proposal(), make_context())
    assert legacy_outcome.status == "DISPATCHED" and len(legacy_calls) == 1
    assert legacy_store.get("run-1").version == 2


# --- WO-BROKER-001 Gate/Broker integration boundaries ---

def test_broker_gate_legacy_path_creates_no_broker_authorization_rows(tmp_path: Path) -> None:
    gate, store, _journal, calls = setup(tmp_path)
    assert gate._isolated_demo_seam is True
    assert gate.gate_authority is None
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1
    conn = sqlite3.connect(store.db_path)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "gate_dispatch_authorizations" not in tables
        assert "gate_dispatch_envelopes" not in tables
    finally:
        conn.close()


def test_broker_gate_batch_mode_flushes_dispatched_before_executor_entry(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    seen_at_exec: dict[str, Any] = {}
    original_flush = journal.flush
    flushed = {"n": 0}

    def counting_flush() -> None:
        flushed["n"] += 1
        original_flush()

    journal.flush = counting_flush  # type: ignore[method-assign]

    def executor(proposal: Proposal) -> None:
        calls.append(proposal)
        seen_at_exec["dispatched"] = any("stage=DISPATCHED" in r for r in reasons(journal))
        seen_at_exec["flush_count"] = flushed["n"]

    gate = isolated_demo_gate(
        PolicyEngine(Registry()), journal, executor,
        floor_enforcer=FloorEnforcer(journal=journal), registry=registry(),
        state_store=store, policy_version="v1",
    )
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1
    assert seen_at_exec["dispatched"] is True
    assert seen_at_exec["flush_count"] >= 2


def test_broker_gate_dispatched_flush_failure_returns_reconciling_no_executor(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(
        PolicyEngine(Registry()), journal, calls.append,
        floor_enforcer=FloorEnforcer(journal=journal), registry=registry(),
        state_store=store, policy_version="v1",
    )
    original_flush = journal.flush
    flushes = {"n": 0}

    def flaky_flush() -> None:
        flushes["n"] += 1
        if flushes["n"] == 2:
            raise RuntimeError("dispatched flush failed")
        original_flush()

    journal.flush = flaky_flush  # type: ignore[method-assign]
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "RECONCILING"
    assert outcome.invariant_id == "journal_pre_dispatch_failed"
    assert calls == []
    assert store.get("run-1").version == 1


def test_broker_gate_legacy_dispatch_with_broker_attached_cannot_mint(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, isolated_demo_seam=False)
    assert gate.gate_authority is not None

    class Provider:
        def fetch(self, _ref: str) -> Any:
            raise AssertionError("legacy dispatch must not access credentials")

        def status(self, _ref: str) -> Any:
            raise AssertionError("legacy dispatch must not access credentials")

    broker = Broker(
        tmp_path / "broker", gate.gate_authority, AdapterRegistry([]), Provider(), journal,
    )
    try:
        gate.attach_broker(broker)
        decision = gate.dispatch(make_proposal())
        assert decision.verdict == "DENY" and calls == []
        assert "legacy Gate.dispatch is disabled" in decision.reason
        conn = sqlite3.connect(store.db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_envelopes").fetchone()[0] == 0
        finally:
            conn.close()
    finally:
        broker.close()


def test_strict_gate_without_broker_blocks_enforce_with_zero_executor_calls_and_authority_rows(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, isolated_demo_seam=False)
    assert gate._isolated_demo_seam is False
    assert gate.gate_authority is not None
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "broker_required"
    assert calls == []
    assert store.get("run-1").version == 1
    stages = reasons(journal)
    assert any("stage=BLOCKED" in r and "attached Broker" in r for r in stages)
    assert not any("stage=PREPARED" in r or "stage=DISPATCHED" in r or "stage=COMMITTED" in r for r in stages)
    conn = sqlite3.connect(store.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_envelopes").fetchone()[0] == 0
        claim_tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "gate_dispatch_claims" in claim_tables:
            assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_claims").fetchone()[0] == 0
    finally:
        conn.close()


def test_strict_gate_without_broker_legacy_dispatch_is_denied_with_zero_executor_calls(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, isolated_demo_seam=False)
    decision = gate.dispatch(make_proposal())
    assert decision.verdict == "DENY"
    assert calls == []
    assert "legacy Gate.dispatch is disabled" in decision.reason
    assert store.get("run-1").version == 1
    records = [r for r in journal.records() if r.get("record_type") == "DECISION_RECORDED"]
    assert records and records[-1]["verdict"] == "DENY"
    conn = sqlite3.connect(store.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_envelopes").fetchone()[0] == 0
    finally:
        conn.close()


def test_isolated_demo_seam_is_non_authoritative_and_cannot_attach_broker(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(
        PolicyEngine(Registry()), journal, calls.append,
        floor_enforcer=FloorEnforcer(journal=journal), registry=registry(),
        state_store=store, policy_version="v1",
    )
    assert gate._isolated_demo_seam is True
    assert gate.gate_authority is None
    with pytest.raises(ValueError, match="isolated demo seam cannot attach a Broker"):
        gate.attach_broker(object())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="isolated demo seam cannot be constructed with a Broker"):
        isolated_demo_gate(PolicyEngine(Registry()), journal, calls.append, broker=object())
    with pytest.raises(TypeError):
        Gate(PolicyEngine(Registry()), journal, calls.append, broker=object(), isolated_demo_seam=True)  # type: ignore[call-arg]
    assert not hasattr(Gate, "for_isolated_demo")
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "DISPATCHED" and len(calls) == 1
    assert store.get("run-1").version == 2
    decision = gate.dispatch(make_proposal())
    assert decision.verdict == "DENY" and len(calls) == 1


def test_runtime_modules_cannot_select_demo_seam_and_public_gate_api_is_strict(tmp_path: Path) -> None:
    assert not hasattr(Gate, "for_isolated_demo")
    assert "isolated_demo_seam" not in inspect.signature(Gate).parameters
    root = Path(__file__).resolve().parent.parent / "src" / "myceline"
    demo_modules = {"demo.py", "interactive_demo.py", "demo_seam.py"}
    forbidden = re.compile(
        r"\bfor_isolated_demo\b|\bGate\.for_isolated_demo\b|\bisolated_demo_seam\b|\bisolated_demo_gate\b|\bdemo_seam\b"
    )

    def seam_reference_errors(scan_root: Path, paths: list[Path]) -> list[str]:
        errors: list[str] = []
        for path in sorted(paths):
            rel = path.relative_to(scan_root).as_posix()
            text = path.read_text(encoding="utf-8")
            if rel == "gate.py":
                if forbidden.search(text) is not None or "for_isolated_demo" in text or "isolated_demo_seam=" in text:
                    errors.append(rel)
                scrubbed = (
                    text.replace("_ISOLATED_DEMO_SEAM", "")
                    .replace("_isolated_demo_seam", "")
                    .replace("demo_seam_broker_conflict", "")
                )
                if re.search(r"demo_seam", scrubbed, re.IGNORECASE) is not None:
                    errors.append(rel)
                continue
            if rel in demo_modules:
                if "Gate.for_isolated_demo" in text or "isolated_demo_seam=True" in text:
                    errors.append(rel)
                continue
            if forbidden.search(text) is not None or re.search(r"demo_seam|isolated_demo", text, re.IGNORECASE) is not None:
                errors.append(rel)
        return sorted(set(errors))

    assert seam_reference_errors(root, list(root.rglob("*.py"))) == []

    fake_root = tmp_path / "myceline"
    nested = fake_root / "nested" / "runtime.py"
    nested.parent.mkdir(parents=True)
    nested.write_text("from ..demo_seam import isolated_demo_gate\n", encoding="utf-8")
    assert seam_reference_errors(fake_root, [nested]) == ["nested/runtime.py"]
    selector = fake_root / "nested" / "runtime_selector.py"
    selector.write_text("class RuntimeGate(Gate):\n    _ISOLATED_DEMO_SEAM = True\n", encoding="utf-8")
    assert seam_reference_errors(fake_root, [selector]) == ["nested/runtime_selector.py"]
    for name in sorted(demo_modules):
        approved = fake_root / name
        approved.write_text("from .demo_seam import isolated_demo_gate\n", encoding="utf-8")
        assert seam_reference_errors(fake_root, [approved]) == []

    allowed_root = tmp_path / "allowed_gate"
    allowed_root.mkdir()
    allowed_gate = allowed_root / "gate.py"
    allowed_gate.write_text("class Gate:\n    _ISOLATED_DEMO_SEAM = False\n", encoding="utf-8")
    assert seam_reference_errors(allowed_root, [allowed_gate]) == []
    unexpected_gate = allowed_root / "gate.py"
    unexpected_gate.write_text(
        "class Gate:\n    _ISOLATED_DEMO_SEAM = False\n    def bad(self):\n        return self._demo_seam_selector\n",
        encoding="utf-8",
    )
    assert seam_reference_errors(allowed_root, [unexpected_gate]) == ["gate.py"]


@pytest.mark.parametrize("isolated_demo_seam", [False, True])
def test_dispatch_policy_exception_records_disabled_denial_and_never_executes(
    tmp_path: Path, isolated_demo_seam: bool
) -> None:
    gate, store, journal, calls = setup(tmp_path, isolated_demo_seam=isolated_demo_seam)

    def boom(_proposal: Proposal) -> Any:
        raise RuntimeError("policy unavailable")

    gate._policy.decide = boom  # type: ignore[method-assign]
    decision = gate.dispatch(make_proposal())
    assert decision.verdict == "DENY"
    assert "legacy Gate.dispatch is disabled" in decision.reason
    assert calls == []
    assert journal.validate() is True
    records = [r for r in journal.records() if r.get("record_type") == "DECISION_RECORDED"]
    assert records and records[-1]["verdict"] == "DENY"
    assert "legacy Gate.dispatch is disabled" in records[-1]["reason"]
    conn = sqlite3.connect(store.db_path)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ("gate_dispatch_authorizations", "gate_dispatch_envelopes"):
            if table in tables:
                assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    finally:
        conn.close()


def test_strict_gate_without_broker_blocks_park_policy_without_park_state(tmp_path: Path) -> None:
    gate, store, journal, calls = setup(tmp_path, always_human=("fs",), isolated_demo_seam=False)
    outcome = gate.enforce(make_proposal(), make_context())
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "broker_required"
    assert calls == []
    assert store.get("run-1").version == 1
    conn = sqlite3.connect(store.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM state_objects WHERE object_id LIKE 'park:%'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_envelopes").fetchone()[0] == 0
    finally:
        conn.close()
    stages = reasons(journal)
    assert any("stage=BLOCKED" in r and "attached Broker" in r for r in stages)
    assert not any("stage=PARKED" in r or "stage=DISPATCHED" in r for r in stages)
