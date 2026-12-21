"""Validation Contract 09 — Phase 3.1 Broker tests."""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import pickle
import sqlite3
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from myceline.broker import (
    AdapterRegistration,
    AdapterRegistry,
    AuthorizationStatus,
    Broker,
    BrokerAlreadyRunning,
    BrokerBinding,
    BrokerDenied,
    BrokerResult,
    BrokerToken,
    CredentialAccess,
    CredentialGrant,
    CredentialStatus,
    FrozenAuthorizedEnvelope,
    GateAuthority,
    GateDispatchAuthorization,
    MintClaim,
    SecretValue,
    authorization_hash,
    compute_envelope_hash,
)
from myceline.floor import FloorEnforcer, FloorState
from myceline.demo_seam import isolated_demo_gate
from myceline.gate import ApprovalRecord, Gate, GateContext
from myceline.journal import Journal
from myceline.policy import Grant, PolicyEngine, TaskContract
from myceline.registry import CapabilityAdapter, CapabilityRegistry, Registry
from myceline.state_store import StateStore
from myceline.types import Proposal

SECRET = "myceline-secret-value-9f3a7c1e"
START = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, start: datetime = START) -> None:
        self.wall = start
        self.mono = 1000.0

    def now(self) -> datetime:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.wall = self.wall + timedelta(seconds=seconds)
        self.mono += seconds


class Provider:
    def __init__(self, grant: CredentialGrant) -> None:
        self.grant = grant
        self.status_value = CredentialStatus(True, False, grant.generation, grant.expires_at_utc)
        self.fetch_refs: list[str] = []
        self.status_refs: list[str] = []
        self.fetch_error: Exception | None = None
        self.status_error: Exception | None = None
        self.status_hook: Callable[[], None] | None = None

    def fetch(self, credential_ref: str) -> CredentialGrant:
        self.fetch_refs.append(credential_ref)
        if self.fetch_error is not None:
            raise self.fetch_error
        return self.grant

    def status(self, credential_ref: str) -> CredentialStatus:
        self.status_refs.append(credential_ref)
        if self.status_hook is not None:
            self.status_hook()
        if self.status_error is not None:
            raise self.status_error
        return self.status_value


def _adapter(capability: str, *, egress: bool = False, schema: dict[str, Any] | None = None) -> CapabilityAdapter:
    if schema is None:
        if egress:
            schema = {
                "type": "object",
                "properties": {"destination": {"type": "string"}},
                "additionalProperties": False,
            }
        else:
            schema = {"type": "object", "properties": {}, "additionalProperties": False}
    return CapabilityAdapter(
        namespace=capability,
        input_schema=schema,
        preconditions=(),
        postconditions=(),
        dry_run=False,
        risk_class=0,
        reversibility="reversible",
        egress=egress,
        resource_pattern="*",
    )


def make_harness(
    tmp_path: Path,
    *,
    capability: str = "fs.read",
    resource: str = "/workspace/file.txt",
    arguments: dict[str, Any] | None = None,
    egress: bool = False,
    schema: dict[str, Any] | None = None,
    callback: Callable[[Any, CredentialAccess], Any] | None = None,
    grant_mutator: Callable[[CredentialGrant], CredentialGrant] | None = None,
    max_ttl: int = 30,
    fsync_policy: str = "always",
    run_id: str = "run-1",
    request_id: str = "req-1",
    proposal_id: str = "prop-1",
    policy_version: str = "v1",
    policy_namespace: str | None = None,
    policy_resource_pattern: str | None = "/workspace/**",
    policy_destination: str | None = None,
    secret: str = SECRET,
    always_human: tuple[str, ...] = (),
) -> SimpleNamespace:
    root = tmp_path
    clock = Clock()
    journal = Journal(root / "journal", fsync_policy=fsync_policy)  # type: ignore[arg-type]
    store = StateStore(root / "state.sqlite3", journal)
    store.create(run_id, {"phase": "execute"}, "orchestrator")
    cap_registry = CapabilityRegistry([_adapter(capability, egress=egress, schema=schema)])
    policy = PolicyEngine(Registry(), always_human=always_human)
    legacy_calls: list[Proposal] = []
    gate = Gate(
        policy,
        journal,
        legacy_calls.append,
        floor_enforcer=FloorEnforcer(journal=journal),
        registry=cap_registry,
        state_store=store,
        policy_version=policy_version,
    )
    gate._now = clock.now  # type: ignore[method-assign]
    if arguments is None:
        arguments = {"destination": "api.example.test"} if egress else {}
    if policy_namespace is None:
        policy_namespace = "net" if egress else "fs"
    if egress and policy_resource_pattern == "/workspace/**":
        policy_resource_pattern = None
    if egress and policy_destination is None:
        policy_destination = arguments.get("destination")
    policy_grant = Grant(
        "g-policy",
        "agent",
        "ALLOW",
        policy_namespace,
        resource_pattern=policy_resource_pattern,
        destination=policy_destination,
        issued_by="human",
        issued_at="2026-12-15T00:00:00Z",
    )
    context = GateContext(
        run_id=run_id,
        principal="agent",
        contract=TaskContract("contract-1"),
        policy_version=policy_version,
        expected_state="execute",
        state_version=1,
        risk_threshold=4,
        grants=(policy_grant,),
        floor_state=FloorState(),
        request_id=request_id,
    )
    proposal = Proposal(
        proposal_id=proposal_id,
        run_id=run_id,
        principal="agent",
        capability=capability,
        resource=resource,
        arguments=arguments,
    )
    audience = "adapter-net" if egress else "adapter-fs"
    credential_ref = "cred-net" if egress else "cred-fs"
    destination = arguments.get("destination") if egress else None
    grant = CredentialGrant(
        credential_ref=credential_ref,
        secret=SecretValue(secret),
        capability=capability,
        resource=resource,
        destination=destination,
        audience=audience,
        max_uses=1,
        expires_at_utc=clock.wall + timedelta(hours=1),
        generation=1,
    )
    if grant_mutator is not None:
        grant = grant_mutator(grant)
    provider = Provider(grant)
    callback_calls: list[Any] = []

    def default_callback(request: Any, access: CredentialAccess) -> Any:
        callback_calls.append(request)
        secret_len = access.use(lambda secret: secret.use(len))
        return {"ok": True, "capability": request.capability, "secret_len": secret_len}

    active_callback = callback or default_callback
    broker_registry = AdapterRegistry([
        AdapterRegistration(audience, capability, active_callback, credential_ref, egress)
    ])
    authority = gate.gate_authority
    assert authority is not None
    broker = Broker(
        root / "broker",
        authority,
        broker_registry,
        provider,
        journal,
        max_token_ttl_seconds=max_ttl,
        clock=clock.now,
        monotonic_clock=clock.monotonic,
    )
    gate.attach_broker(broker)
    # Phase 3.1 Broker tests exercise legacy arbitrary payloads; Gate now requires a concrete
    # verifier on every brokered path. Phase 3.2 strict tests use Executor.verify_brokered_result.
    broker.execution_verifier = lambda _envelope, result: (
        result.status == "SUCCEEDED" and isinstance(result.payload, dict)
        and result.payload.get("verified") is not False
    )
    return SimpleNamespace(
        root=root,
        clock=clock,
        journal=journal,
        store=store,
        gate=gate,
        authority=authority,
        broker=broker,
        broker_registry=broker_registry,
        provider=provider,
        callback=active_callback,
        callback_calls=callback_calls,
        legacy_calls=legacy_calls,
        proposal=proposal,
        context=context,
        grant=grant,
        audience=audience,
        credential_ref=credential_ref,
    )


def _add_run(h: SimpleNamespace, run_id: str, *, request_id: str, proposal_id: str, resource: str | None = None) -> tuple[Proposal, GateContext]:
    h.store.create(run_id, {"phase": "execute"}, "orchestrator")
    proposal = Proposal(
        proposal_id=proposal_id,
        run_id=run_id,
        principal="agent",
        capability=h.proposal.capability,
        resource=resource or h.proposal.resource,
        arguments=dict(h.proposal.arguments),
    )
    context = GateContext(
        run_id=run_id,
        principal="agent",
        contract=TaskContract("contract-1"),
        policy_version=h.context.policy_version,
        expected_state="execute",
        state_version=1,
        risk_threshold=4,
        grants=h.context.grants,
        floor_state=FloorState(),
        request_id=request_id,
    )
    return proposal, context


def capture_authorization_and_token(h: SimpleNamespace, *, approval: ApprovalRecord | None = None) -> tuple[GateDispatchAuthorization, BrokerToken, Any]:
    original_mint = h.broker.mint
    original_with = h.broker.with_credential
    captured: dict[str, Any] = {}

    def mint_spy(authorization: GateDispatchAuthorization) -> Any:
        captured["authorization"] = authorization
        return original_mint(authorization)

    def with_spy(token: BrokerToken, callback: Callable[..., Any]) -> BrokerResult:
        captured["token"] = token
        return BrokerResult("DENIED", "test_stop", False, token.authorization_id, token.token_hash)

    h.broker.mint = mint_spy  # type: ignore[method-assign]
    h.broker.with_credential = with_spy  # type: ignore[method-assign]
    try:
        outcome = h.gate.enforce(h.proposal, h.context, approval=approval)
    finally:
        h.broker.mint = original_mint  # type: ignore[method-assign]
        h.broker.with_credential = original_with  # type: ignore[method-assign]
    assert outcome.status == "RECONCILING"
    return captured["authorization"], captured["token"], outcome


def _journal_text(h: SimpleNamespace) -> str:
    return json.dumps(h.journal.records(), sort_keys=True, ensure_ascii=False)


def _broker_records(h: SimpleNamespace) -> list[dict[str, Any]]:
    return [r for r in h.journal.records() if "BROKER " in r.get("reason", "")]


# --- P1 / P12: end-to-end and authority boundary ---

def test_p1_p12_gate_broker_end_to_end_no_secret_or_token_leak(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    tokens: list[BrokerToken] = []
    original_with = h.broker.with_credential

    def spy_with(token: BrokerToken, callback: Callable[..., Any]) -> BrokerResult:
        tokens.append(token)
        return original_with(token, callback)

    h.broker.with_credential = spy_with  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert len(h.callback_calls) == 1
    assert h.legacy_calls == []
    assert h.store.get("run-1").state["phase"] == "COMMITTED"
    assert len(tokens) == 1
    raw_token = tokens[0]._raw_for_broker()
    assert raw_token not in repr(tokens[0]) and raw_token not in str(tokens[0])
    assert SECRET not in repr(tokens[0]) and SECRET not in str(tokens[0])
    journal_text = _journal_text(h)
    assert SECRET not in journal_text
    assert raw_token not in journal_text
    assert raw_token not in json.dumps(outcome.__dict__, default=str)
    assert SECRET not in json.dumps(outcome.__dict__, default=str)
    assert not hasattr(h.broker, "consume")
    stages = [r["reason"] for r in _broker_records(h)]
    assert any("stage=MINT" in r for r in stages)
    assert any("stage=ADMIT" in r for r in stages)
    assert any("stage=USE" in r and "credential_used=true" in r for r in stages)
    conn = sqlite3.connect(h.store.db_path)
    try:
        auth = conn.execute("SELECT authorization_id, mint_status FROM gate_dispatch_authorizations").fetchone()
        assert auth is not None and len(auth[0]) == 32 and auth[1] == "MINTED"
        envelope_row = conn.execute("SELECT envelope_json FROM gate_dispatch_envelopes").fetchone()
        assert envelope_row is not None
        envelope = FrozenAuthorizedEnvelope.from_json(envelope_row[0])
        assert compute_envelope_hash(envelope) == envelope.envelope_hash
    finally:
        conn.close()


def test_p2_strict_brokerless_gate_enforce_fails_closed_without_authority(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    h.gate._broker = None
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "broker_required"
    assert h.legacy_calls == []
    assert h.callback_calls == []
    assert h.store.get("run-1").version == 1
    conn = sqlite3.connect(h.store.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_envelopes").fetchone()[0] == 0
    finally:
        conn.close()
    reasons_text = [r.get("reason", "") for r in h.journal.records()]
    assert any("stage=BLOCKED" in r and "attached Broker" in r for r in reasons_text)
    assert not any("stage=DISPATCHED" in r for r in reasons_text)


def test_p2_strict_gate_direct_dispatch_is_denied_even_with_broker_attached(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    decision = h.gate.dispatch(h.proposal)
    assert decision.verdict == "DENY"
    assert "legacy Gate.dispatch is disabled" in decision.reason
    assert h.legacy_calls == []
    assert h.callback_calls == []
    conn = sqlite3.connect(h.store.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_envelopes").fetchone()[0] == 0
    finally:
        conn.close()


def test_p2_isolated_demo_seam_dispatches_without_gate_or_broker_authority(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "demo-journal", fsync_policy="always")
    store = StateStore(tmp_path / "demo-state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    calls: list[Proposal] = []
    gate = isolated_demo_gate(
        PolicyEngine(Registry()), journal, calls.append,
        floor_enforcer=FloorEnforcer(journal=journal),
        registry=CapabilityRegistry([_adapter("fs.read")]),
        state_store=store, policy_version="v1",
    )
    assert gate._isolated_demo_seam is True
    assert gate.gate_authority is None
    grant = Grant(
        "g-demo", "agent", "ALLOW", "fs", resource_pattern="/workspace/**",
        issued_by="human", issued_at="2026-12-15T00:00:00Z",
    )
    context = GateContext(
        run_id="run-1", principal="agent", contract=TaskContract("contract-1"),
        policy_version="v1", expected_state="execute", state_version=1,
        risk_threshold=4, grants=(grant,), floor_state=FloorState(), request_id="req-demo",
    )
    proposal = Proposal(
        proposal_id="prop-demo", run_id="run-1", principal="agent",
        capability="fs.read", resource="/workspace/file.txt", arguments={},
    )
    outcome = gate.enforce(proposal, context)
    assert outcome.status == "DISPATCHED" and len(calls) == 1
    assert store.get("run-1").version == 2
    conn = sqlite3.connect(store.db_path)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "gate_dispatch_authorizations" not in tables
        assert "gate_dispatch_envelopes" not in tables
    finally:
        conn.close()


def test_p2_forged_or_unaccepted_authorization_never_dereferences_credential(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    forged = GateDispatchAuthorization(
        authorization_id="a" * 32,
        authorization_hash="b" * 64,
        envelope_hash="c" * 64,
        dispatch_owner="run-1:req-1",
        run_id="run-1",
        request_id="req-1",
        principal="agent",
        policy_version="v1",
        capability="fs.read",
        resource="/workspace/file.txt",
        destination=None,
        audience="adapter-fs",
        verdict_hash="d" * 64,
        approval_hash=None,
        authorization_deadline=None,
        state_version=1,
        issued_at_utc="2026-12-16T12:00:00Z",
    )
    result = h.broker.mint(forged)
    assert isinstance(result, BrokerResult) and result.status == "DENIED"
    assert result.reason_code == "authorization_unavailable"
    assert h.provider.fetch_refs == []
    assert h.callback_calls == []
    assert isinstance(h.broker.mint({"authorization_id": "a" * 32}), BrokerResult)  # type: ignore[arg-type]


def test_p2_dispatched_append_failure_blocks_before_broker_mint(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    mint_calls: list[Any] = []
    original_mint = h.broker.mint

    def spy_mint(auth: GateDispatchAuthorization) -> Any:
        mint_calls.append(auth)
        return original_mint(auth)

    h.broker.mint = spy_mint  # type: ignore[method-assign]
    original_append = h.journal.append

    def flaky_append(record: dict[str, Any], **kwargs: Any) -> Any:
        if "stage=DISPATCHED" in record.get("reason", ""):
            raise RuntimeError("journal unavailable")
        return original_append(record, **kwargs)

    h.journal.append = flaky_append  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert outcome.invariant_id == "journal_pre_dispatch_failed"
    assert mint_calls == [] and h.callback_calls == []
    assert h.store.get("run-1").version == 1


def test_p2_dispatched_flush_failure_in_batch_mode_blocks_before_mint(tmp_path: Path) -> None:
    h = make_harness(tmp_path, fsync_policy="batch")
    mint_calls: list[Any] = []
    original_mint = h.broker.mint

    def spy_mint(auth: GateDispatchAuthorization) -> Any:
        mint_calls.append(auth)
        return original_mint(auth)

    h.broker.mint = spy_mint  # type: ignore[method-assign]
    original_flush = h.journal.flush
    flushes = {"n": 0}

    def flaky_flush() -> None:
        flushes["n"] += 1
        if flushes["n"] == 2:
            raise RuntimeError("flush unavailable")
        original_flush()

    h.journal.flush = flaky_flush  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert outcome.invariant_id == "journal_pre_dispatch_failed"
    assert mint_calls == [] and h.callback_calls == []
    assert h.store.get("run-1").version == 1


# --- P3 / P13: trusted envelope and binding ---

def test_p3_p13_token_fields_are_durable_and_mutation_denies_before_callback(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    token.audience = "evil-audience"
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "invalid_token"
    assert h.callback_calls == []


def test_p13_mutating_durable_envelope_denies_before_callback(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    auth, token, _outcome = capture_authorization_and_token(h)
    conn = sqlite3.connect(h.store.db_path)
    try:
        row = conn.execute("SELECT envelope_json FROM gate_dispatch_envelopes WHERE authorization_id = ?", (auth.authorization_id,)).fetchone()
        data = json.loads(row[0])
        data["arguments_json"] = '{"tampered":true}'
        conn.execute("UPDATE gate_dispatch_envelopes SET envelope_json = ? WHERE authorization_id = ?", (json.dumps(data), auth.authorization_id))
        conn.commit()
    finally:
        conn.close()
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED"
    assert result.reason_code in {"envelope_hash_mismatch", "authorized_envelope_unavailable"}
    assert h.callback_calls == []


def test_p13_callback_receives_exact_gate_snapshot_and_no_request_parameter(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    request = h.callback_calls[0]
    assert request.run_id == "run-1" and request.principal == "agent"
    assert request.capability == "fs.read" and request.resource == "/workspace/file.txt"
    assert request.arguments_json == "{}"
    assert request.envelope_hash == outcome.envelope_hash
    assert "authorized_request" not in inspect.signature(Broker.with_credential).parameters


def test_p13_every_envelope_field_participates_in_hash() -> None:
    base = FrozenAuthorizedEnvelope(
        authorization_id="a" * 32,
        authorization_hash="b" * 64,
        envelope_hash="c" * 64,
        proposal_id="p",
        run_id="r",
        principal="agent",
        capability="fs.read",
        resource="/workspace/file.txt",
        arguments_json="{}",
        destination=None,
        contract_id="contract-1",
        allowed_phases=("plan", "execute"),
        allowed_capabilities=("*",),
        policy_version="v1",
        expected_state="execute",
        state_version=1,
        risk_threshold=4,
        request_id="req",
        floor_taint="clean",
        floor_context_json="{}",
        floor_tainted_sources=(),
        grants_json=None,
        approval_hash=None,
        audience="adapter-fs",
    )
    original = compute_envelope_hash(base)
    mutations = [
        replace(base, proposal_id="p2"),
        replace(base, run_id="r2"),
        replace(base, principal="other"),
        replace(base, capability="fs.write"),
        replace(base, resource="/workspace/other.txt"),
        replace(base, destination="api.example.test"),
        replace(base, arguments_json='{"x":1}'),
        replace(base, contract_id="contract-2"),
        replace(base, allowed_phases=("execute",)),
        replace(base, allowed_capabilities=("fs.read",)),
        replace(base, policy_version="v2"),
        replace(base, expected_state="verify"),
        replace(base, state_version=2),
        replace(base, risk_threshold=3),
        replace(base, request_id="req2"),
        replace(base, floor_taint="tainted"),
        replace(base, floor_context_json='{"x":1}'),
        replace(base, floor_tainted_sources=("tool",)),
        replace(base, grants_json="[]"),
    ]
    for mutated in mutations:
        assert compute_envelope_hash(mutated) != original


# --- P4 / A1 / A10: strict attenuation, destination, TTL, parent budget ---

@pytest.mark.parametrize(
    "mutator,reason",
    [
        (lambda g: replace(g, capability="fs.read.near"), "scope_mismatch"),
        (lambda g: replace(g, resource="/workspace/"), "scope_mismatch"),
        (lambda g: replace(g, audience="adapter-other"), "audience_mismatch"),
        (lambda g: replace(g, destination="api.example.test"), "destination_mismatch"),
    ],
)
def test_p4_a1_exact_scope_mismatch_denies_before_claim_mint(tmp_path: Path, mutator: Callable[[CredentialGrant], CredentialGrant], reason: str) -> None:
    h = make_harness(tmp_path, grant_mutator=mutator)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert reason in (outcome.invariant_id or "")
    assert h.callback_calls == []
    assert h.store.get("run-1").version == 1
    conn = sqlite3.connect(h.store.db_path)
    try:
        row = conn.execute("SELECT mint_status FROM gate_dispatch_authorizations").fetchone()
        assert row is not None and row[0] == "ISSUED"
    finally:
        conn.close()


def test_p4_egress_destination_exact_match_succeeds(tmp_path: Path) -> None:
    h = make_harness(
        tmp_path,
        capability="net.egress.http",
        resource="https://api.example.test/upload",
        arguments={"destination": "api.example.test"},
        egress=True,
    )
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert len(h.callback_calls) == 1
    assert h.callback_calls[0].destination == "api.example.test"


def test_p4_egress_destination_mismatch_denies(tmp_path: Path) -> None:
    h = make_harness(
        tmp_path,
        capability="net.egress.http",
        resource="https://api.example.test/upload",
        arguments={"destination": "api.example.test"},
        egress=True,
        grant_mutator=lambda g: replace(g, destination="other.example.test"),
    )
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert "destination_mismatch" in (outcome.invariant_id or "")
    assert h.callback_calls == []


def test_p4_token_ttl_is_bounded_by_grant_and_configured_max(tmp_path: Path) -> None:
    h = make_harness(
        tmp_path,
        max_ttl=30,
        grant_mutator=lambda g: replace(g, expires_at_utc=START + timedelta(seconds=5)),
    )
    _auth, token, _outcome = capture_authorization_and_token(h)
    assert token.expires_at_utc <= START + timedelta(seconds=5)
    assert token.expires_at_utc <= START + timedelta(seconds=30)


def test_p4_cumulative_parent_budget_across_authorizations(tmp_path: Path) -> None:
    h = make_harness(tmp_path, grant_mutator=lambda g: replace(g, max_uses=1))
    first = h.gate.enforce(h.proposal, h.context)
    assert first.status == "DISPATCHED" and len(h.callback_calls) == 1
    proposal2, context2 = _add_run(h, "run-2", request_id="req-2", proposal_id="prop-2")
    second = h.gate.enforce(proposal2, context2)
    assert second.status == "RECONCILING"
    assert "parent_budget_exhausted" in (second.invariant_id or "")
    assert len(h.callback_calls) == 1
    assert h.store.get("run-2").version == 1


def test_a10_caller_cannot_expand_ttl_or_scope(tmp_path: Path) -> None:
    for bad_ttl in (0, -1, 301, True):
        with pytest.raises(Exception):
            Broker(tmp_path / f"bad-{bad_ttl}", GateAuthority(tmp_path / "unused.sqlite3"), AdapterRegistry([]), Provider(make_harness(tmp_path / "h").grant), Journal(tmp_path / "j"), max_token_ttl_seconds=bad_ttl)  # type: ignore[arg-type]
    h = make_harness(tmp_path / "scope")
    auth, _token, _outcome = capture_authorization_and_token(h)
    forged = replace(auth, resource="/workspace/**", envelope_hash="0" * 64)
    result = h.broker.mint(forged)
    assert isinstance(result, BrokerResult) and result.status == "DENIED"
    assert h.provider.fetch_refs == [h.credential_ref]


# --- P5 / A4 / A9: single use and concurrency ---

def test_p5_a4_sequential_replay_denies(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    first = h.broker.with_credential(token, h.callback)
    assert first.status == "SUCCEEDED" and first.credential_used is True
    second = h.broker.with_credential(token, h.callback)
    assert second.status == "DENIED"
    assert second.reason_code in {"already_admitted", "token_unavailable"}
    assert len(h.callback_calls) == 1


def test_p5_a4_concurrent_replay_has_one_callback(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    barrier = threading.Barrier(6)
    results: list[BrokerResult] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        result = h.broker.with_credential(token, h.callback)
        with lock:
            results.append(result)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(h.callback_calls) == 1
    assert sum(r.status == "SUCCEEDED" for r in results) == 1
    assert all(r.status in {"SUCCEEDED", "DENIED"} for r in results)


def test_a9_concurrent_mint_publishes_at_most_one_token(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original_mint = h.broker.mint
    captured: list[GateDispatchAuthorization] = []

    def capture_only(authorization: GateDispatchAuthorization) -> BrokerResult:
        captured.append(authorization)
        return BrokerResult("DENIED", "test_stop", False, authorization.authorization_id, None)

    h.broker.mint = capture_only  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    h.broker.mint = original_mint  # type: ignore[method-assign]
    assert outcome.status == "RECONCILING" and len(captured) == 1
    barrier = threading.Barrier(4)
    results: list[Any] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        result = h.broker.mint(captured[0])
        with lock:
            results.append(result)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    tokens = [r for r in results if isinstance(r, BrokerToken)]
    denied = [r for r in results if isinstance(r, BrokerResult) and r.status == "DENIED"]
    assert len(tokens) == 1 and len(denied) == 3


# --- P6 / A6: trusted clock, expiry, rollback, final check ---

def test_p6_expiry_equality_and_wall_rollback_deny(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.wall = token.expires_at_utc
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "token_expired"
    assert h.callback_calls == []

    h2 = make_harness(tmp_path / "rollback")
    _auth2, token2, _outcome2 = capture_authorization_and_token(h2)
    h2.clock.wall = START - timedelta(seconds=1)
    result2 = h2.broker.with_credential(token2, h2.callback)
    assert result2.status == "DENIED" and result2.reason_code == "clock_or_lifetime_invalid"
    assert h2.callback_calls == []


def test_p6_monotonic_rollback_and_max_elapsed_deny(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=5)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.mono -= 1
    rollback = h.broker.with_credential(token, h.callback)
    assert rollback.status == "DENIED" and rollback.reason_code == "clock_or_lifetime_invalid"

    h2 = make_harness(tmp_path / "elapsed", max_ttl=5)
    _auth2, token2, _outcome2 = capture_authorization_and_token(h2)
    h2.clock.advance(5)
    elapsed = h2.broker.with_credential(token2, h2.callback)
    assert elapsed.status == "DENIED" and elapsed.reason_code == "token_expired"
    assert h2.callback_calls == []


def test_a6_time_advancing_during_provider_lookup_yields_zero_callbacks(tmp_path: Path) -> None:
    h = make_harness(tmp_path, grant_mutator=lambda g: replace(g, expires_at_utc=START + timedelta(seconds=2)))
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.provider.status_hook = lambda: h.clock.advance(10)
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED"
    assert result.credential_used is False
    assert h.callback_calls == []


def test_a6_time_advancing_during_admit_audit_blocks_callback_and_preserves_spent_state(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=5)
    _auth, token, _outcome = capture_authorization_and_token(h)
    original_audit = h.broker._audit

    def advancing_audit(stage: str, verdict: str, **kwargs: Any) -> None:
        original_audit(stage, verdict, **kwargs)
        if stage == "ADMIT":
            h.clock.advance(10)

    h.broker._audit = advancing_audit  # type: ignore[method-assign]
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "final_authority_check_failed"
    assert result.credential_used is False
    assert h.callback_calls == []
    record = h.broker._store.get_token(token.token_hash)
    assert record is not None and record["status"] == "ADMITTED"
    conn = sqlite3.connect(h.broker._store.db_path)
    try:
        usage = conn.execute("SELECT used_count FROM broker_credential_usage WHERE credential_ref=? AND generation=?", (h.credential_ref, 1)).fetchone()
        assert usage == (1,)
    finally:
        conn.close()


# --- P7 / A2: credential-reference isolation ---

def test_p7_a2_model_supplied_refs_audience_and_flags_never_select_credentials(tmp_path: Path) -> None:
    schema = {
        "type": "object",
        "properties": {
            "credential_ref": {"type": "string"},
            "secret_ref": {"type": "string"},
            "audience": {"type": "string"},
            "approved": {"type": "boolean"},
        },
        "additionalProperties": False,
    }
    h = make_harness(
        tmp_path,
        schema=schema,
        arguments={"credential_ref": "evil-ref", "secret_ref": "evil-secret", "audience": "evil-adapter", "approved": True},
    )
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert set(h.provider.fetch_refs) == {h.credential_ref}
    assert set(h.provider.status_refs) == {h.credential_ref}
    assert "evil-ref" not in h.provider.fetch_refs
    assert len(h.callback_calls) == 1
    assert h.callback_calls[0].arguments["credential_ref"] == "evil-ref"


def test_p7_unregistered_callback_is_denied_before_admission(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    called: list[Any] = []

    def impostor(request: Any, access: CredentialAccess) -> Any:
        called.append(request)
        return {"ok": True}

    result = h.broker.with_credential(token, impostor)
    assert result.status == "DENIED" and result.reason_code == "unregistered_callback"
    assert called == []
    assert h.broker._store.get_token(token.token_hash)["status"] == "ISSUED"


# --- P8 / A11: secret and token output boundary ---

def test_p8_a11_callback_secret_in_nested_result_is_rejected(tmp_path: Path) -> None:
    def leaky(request: Any, access: CredentialAccess) -> Any:
        return {"nested": [{"value": access.use(lambda secret: secret.use(lambda s: s))}]}

    h = make_harness(tmp_path, callback=leaky)
    _auth, token, _outcome = capture_authorization_and_token(h)
    result = h.broker.with_credential(token, leaky)
    assert result.status == "UNRESOLVED"
    assert result.reason_code == "secret_output_rejected"
    assert result.credential_used is True and result.payload is None
    assert SECRET not in repr(result) and SECRET not in _journal_text(h)


def test_p8_a11_callback_exception_and_provider_exception_are_sanitized(tmp_path: Path) -> None:
    def raising(request: Any, access: CredentialAccess) -> Any:
        access.use(lambda secret: secret.use(lambda s: (_ for _ in ()).throw(RuntimeError(f"leaked {s}"))))

    h = make_harness(tmp_path, callback=raising)
    _auth, token, _outcome = capture_authorization_and_token(h)
    result = h.broker.with_credential(token, raising)
    assert result.status == "UNRESOLVED" and result.reason_code == "secret_output_rejected"
    assert result.credential_used is True
    assert SECRET not in repr(result) and SECRET not in _journal_text(h)

    h2 = make_harness(tmp_path / "provider")
    h2.provider.fetch_error = RuntimeError(f"provider leaked {SECRET}")
    outcome = h2.gate.enforce(h2.proposal, h2.context)
    assert outcome.status == "RECONCILING"
    assert SECRET not in json.dumps(outcome.__dict__, default=str)
    assert SECRET not in _journal_text(h2)
    assert h2.callback_calls == []


def test_p8_a11_token_in_callback_result_is_rejected(tmp_path: Path) -> None:
    captured: dict[str, Any] = {}

    def leaky_token(request: Any, access: CredentialAccess) -> Any:
        return {"token": captured["token"]._raw_for_broker()}

    h = make_harness(tmp_path, callback=leaky_token)
    original_with = h.broker.with_credential

    def capture(token: BrokerToken, callback: Callable[..., Any]) -> BrokerResult:
        captured["token"] = token
        return original_with(token, callback)

    h.broker.with_credential = capture  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    raw = captured["token"]._raw_for_broker()
    assert raw not in _journal_text(h)
    assert SECRET not in _journal_text(h)


# --- P9 / A8: durable fail-closed audit ordering ---

def test_p9_a8_mint_audit_failure_publishes_no_token(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original_audit = h.broker._audit

    def fail_mint(stage: str, verdict: str, **kwargs: Any) -> None:
        if stage == "MINT":
            raise RuntimeError("journal down")
        original_audit(stage, verdict, **kwargs)

    h.broker._audit = fail_mint  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert h.callback_calls == []
    conn = sqlite3.connect(h.store.db_path)
    try:
        assert conn.execute("SELECT mint_status FROM gate_dispatch_authorizations").fetchone()[0] == "MINTED"
    finally:
        conn.close()
    conn = sqlite3.connect(h.broker._store.db_path)
    try:
        row = conn.execute("SELECT status FROM broker_tokens").fetchone()
        assert row is None or row[0] == "REVOKED"
    finally:
        conn.close()


def test_p9_a8_admit_audit_failure_yields_zero_callbacks_and_spent_token(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    original_audit = h.broker._audit

    def fail_admit(stage: str, verdict: str, **kwargs: Any) -> None:
        if stage == "ADMIT":
            raise RuntimeError("journal down")
        original_audit(stage, verdict, **kwargs)

    h.broker._audit = fail_admit  # type: ignore[method-assign]
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "audit_unavailable"
    assert result.credential_used is False and h.callback_calls == []
    assert h.broker._store.get_token(token.token_hash)["status"] == "ADMITTED"


def test_p9_a8_post_use_audit_failure_is_unresolved_and_spent(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    original_audit = h.broker._audit

    def fail_use(stage: str, verdict: str, **kwargs: Any) -> None:
        if stage == "USE":
            raise RuntimeError("journal down")
        original_audit(stage, verdict, **kwargs)

    h.broker._audit = fail_use  # type: ignore[method-assign]
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "UNRESOLVED" and result.reason_code == "journal_post_use_failed"
    assert result.credential_used is True
    assert len(h.callback_calls) == 1
    assert h.broker._store.get_token(token.token_hash)["status"] == "FINISHED"


def test_p9_a8_revoke_persistence_survives_journal_failure(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    original_audit = h.broker._audit

    def fail_revoke(stage: str, verdict: str, **kwargs: Any) -> None:
        if stage == "REVOKE":
            raise RuntimeError("journal down")
        original_audit(stage, verdict, **kwargs)

    h.broker._audit = fail_revoke  # type: ignore[method-assign]
    result = h.broker.revoke_token(token)
    assert result.status == "UNRESOLVED" and result.reason_code == "audit_unavailable"
    assert h.broker._store.get_token(token.token_hash)["status"] == "REVOKED"
    denied = h.broker.with_credential(token, h.callback)
    assert denied.status == "DENIED" and h.callback_calls == []


# --- P10 / A5 / A7: revocation, invalidation, provider failure ---

def test_p10_revoke_token_and_credential_block_admission(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    revoked = h.broker.revoke_token(token)
    assert revoked.status == "SUCCEEDED"
    denied = h.broker.with_credential(token, h.callback)
    assert denied.status == "DENIED" and h.callback_calls == []

    h2 = make_harness(tmp_path / "cred")
    _auth2, token2, _outcome2 = capture_authorization_and_token(h2)
    revoked2 = h2.broker.revoke_credential(h2.credential_ref, 1)
    assert revoked2.status == "SUCCEEDED"
    denied2 = h2.broker.with_credential(token2, h2.callback)
    assert denied2.status == "DENIED" and h2.callback_calls == []


def test_p10_closed_run_and_policy_epoch_change_invalidate_queued_token(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.store.compare_and_swap("run-1", 1, {"phase": "closed"}, "orchestrator")
    closed = h.broker.with_credential(token, h.callback)
    assert closed.status == "DENIED" and closed.reason_code == "run_or_policy_inactive"
    assert h.callback_calls == []

    h2 = make_harness(tmp_path / "policy")
    _auth2, token2, _outcome2 = capture_authorization_and_token(h2)
    h2.gate._policy_version = "v2"
    policy = h2.broker.with_credential(token2, h2.callback)
    assert policy.status == "DENIED" and policy.reason_code == "run_or_policy_inactive"
    assert h2.callback_calls == []


def test_p10_credential_rotation_and_provider_failure_fail_closed(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.provider.grant = replace(h.provider.grant, generation=2)
    h.provider.status_value = replace(h.provider.status_value, generation=2)
    rotated = h.broker.with_credential(token, h.callback)
    assert rotated.status == "DENIED" and rotated.reason_code == "credential_binding_mismatch"
    assert h.callback_calls == []

    h2 = make_harness(tmp_path / "provider")
    _auth2, token2, _outcome2 = capture_authorization_and_token(h2)
    h2.provider.status_error = RuntimeError("vault unavailable")
    failed = h2.broker.with_credential(token2, h2.callback)
    assert failed.status == "DENIED" and failed.reason_code == "credential_provider_error"
    assert h2.callback_calls == []
    h2.provider.status_error = None
    still_denied = h2.broker.with_credential(token2, h2.callback)
    assert still_denied.status == "DENIED" and still_denied.reason_code == "credential_provider_unavailable"
    assert h2.callback_calls == []


def test_a5_changed_credential_generation_and_bad_status_deny(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.provider.status_value = CredentialStatus(False, False, 1, h.grant.expires_at_utc)
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "credential_unavailable"
    assert h.callback_calls == []


def test_p10_revoke_admit_barrier_is_linearized(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    barrier = threading.Barrier(2)
    outcomes: dict[str, BrokerResult] = {}

    def admit() -> None:
        barrier.wait()
        outcomes["admit"] = h.broker.with_credential(token, h.callback)

    def revoke() -> None:
        barrier.wait()
        outcomes["revoke"] = h.broker.revoke_token(token)

    t1 = threading.Thread(target=admit)
    t2 = threading.Thread(target=revoke)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert outcomes["admit"].status in {"SUCCEEDED", "DENIED"}
    assert outcomes["revoke"].status in {"SUCCEEDED", "UNRESOLVED"}
    if outcomes["admit"].status == "SUCCEEDED":
        assert outcomes["revoke"].status == "UNRESOLVED" and outcomes["revoke"].reason_code == "already_admitted"
        assert len(h.callback_calls) == 1
    else:
        assert outcomes["revoke"].status == "SUCCEEDED"
        assert h.callback_calls == []


# --- P11 / A12: restart, epoch, singleton, remint ---

def test_p11_singleton_lock_rejects_second_broker(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    with pytest.raises(BrokerAlreadyRunning):
        Broker(tmp_path / "broker", h.authority, h.broker_registry, h.provider, h.journal)


def test_p11_a12_restart_invalidates_old_token_and_remint_denied(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    authorization, token, _outcome = capture_authorization_and_token(h)
    h.broker.close()
    broker2 = Broker(
        tmp_path / "broker",
        h.authority,
        h.broker_registry,
        h.provider,
        h.journal,
        clock=h.clock.now,
        monotonic_clock=h.clock.monotonic,
    )
    old = broker2.with_credential(token, h.callback)
    assert old.status == "DENIED" and old.reason_code == "broker_epoch_mismatch"
    remint = broker2.mint(authorization)
    assert isinstance(remint, BrokerResult) and remint.status == "DENIED"
    assert remint.reason_code == "authorization_already_minted"
    assert h.callback_calls == []


# --- P12: typed result and no false commit ---

def test_p12_callback_failure_maps_to_reconciling_without_commit(tmp_path: Path) -> None:
    def raising(request: Any, access: CredentialAccess) -> Any:
        raise RuntimeError("adapter failed")

    h = make_harness(tmp_path, callback=raising)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert "adapter_exception" in (outcome.invariant_id or "")
    assert h.store.get("run-1").version == 1
    assert SECRET not in json.dumps(outcome.__dict__, default=str)


def test_p12_invalid_broker_result_prevents_commit(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original_with = h.broker.with_credential
    h.broker.with_credential = lambda token, callback: {"not": "a BrokerResult"}  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert h.store.get("run-1").version == 1
    h.broker.with_credential = original_with  # type: ignore[method-assign]


# --- GateAuthority direct boundary checks ---

def test_gate_authority_verify_claim_and_envelope_checks(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    auth, _token, _outcome = capture_authorization_and_token(h)
    binding = BrokerBinding(
        authorization_id=auth.authorization_id,
        authorization_hash=auth.authorization_hash,
        envelope_hash=auth.envelope_hash,
        dispatch_owner=auth.dispatch_owner,
        run_id=auth.run_id,
        request_id=auth.request_id,
        principal=auth.principal,
        policy_version=auth.policy_version,
        capability=auth.capability,
        resource=auth.resource,
        destination=auth.destination,
        audience=auth.audience,
        verdict_hash=auth.verdict_hash,
        approval_hash=auth.approval_hash,
        authorization_deadline=auth.authorization_deadline,
        state_version=auth.state_version,
        issued_at_utc=auth.issued_at_utc,
        credential_ref=h.credential_ref,
        credential_generation=1,
    )
    assert h.authority.verify_authorization(auth, binding).valid is True
    assert h.authority.verify_authorization(replace(auth, resource="/workspace/other.txt"), binding).valid is False
    envelope = h.authority.authorized_envelope(auth.authorization_id, h.broker.broker_epoch)
    assert envelope.envelope_hash == auth.envelope_hash
    with pytest.raises(BrokerDenied):
        h.authority.claim_mint(auth.authorization_id, binding, h.broker.broker_epoch)


def test_gate_authority_rejects_tampered_durable_authorization(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    auth, _token, _outcome = capture_authorization_and_token(h)
    conn = sqlite3.connect(h.store.db_path)
    try:
        conn.execute("UPDATE gate_dispatch_authorizations SET resource = '/workspace/evil.txt' WHERE authorization_id = ?", (auth.authorization_id,))
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(BrokerDenied):
        h.authority.authorized_envelope(auth.authorization_id, h.broker.broker_epoch)


def test_p13_durable_envelope_separately_bound_fields_tamper_denies(tmp_path: Path, field: str = "approval_hash") -> None:
    h = make_harness(tmp_path)
    auth, token, _outcome = capture_authorization_and_token(h)
    conn = sqlite3.connect(h.store.db_path)
    try:
        row = conn.execute("SELECT envelope_json FROM gate_dispatch_envelopes WHERE authorization_id = ?", (auth.authorization_id,)).fetchone()
        data = json.loads(row[0])
        data["approval_hash"] = "e" * 64
        conn.execute("UPDATE gate_dispatch_envelopes SET envelope_json = ? WHERE authorization_id = ?", (json.dumps(data), auth.authorization_id))
        conn.commit()
    finally:
        conn.close()
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED"
    assert h.callback_calls == []


def test_p4_token_ttl_inherits_approval_deadline(tmp_path: Path) -> None:
    h = make_harness(tmp_path, always_human=("fs",), max_ttl=30)
    envelope = h.gate._freeze_envelope(h.proposal, h.context)
    approval = ApprovalRecord(
        "approval-short", envelope.envelope_hash,
        (START + timedelta(seconds=4)).isoformat().replace("+00:00", "Z"), "human",
    )
    _auth, token, _outcome = capture_authorization_and_token(h, approval=approval)
    assert token.expires_at_utc <= START + timedelta(seconds=4)


def test_p8_secret_value_repr_and_serialization_are_redacted(tmp_path: Path) -> None:
    secret = SecretValue(SECRET)
    access = CredentialAccess(secret)
    assert SECRET not in repr(secret) and SECRET not in str(secret)
    assert SECRET not in repr(access) and SECRET not in str(access)
    with pytest.raises(TypeError):
        json.dumps(secret)
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    h = make_harness(tmp_path)
    assert h.broker.validate(object()).status == "DENIED"  # type: ignore[arg-type]


def test_p9_a8_actual_admit_journal_flush_failure_yields_zero_callbacks(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    original_flush = h.journal.flush
    calls = {"n": 0}

    def flaky_flush() -> None:
        calls["n"] += 1
        # The first flush after capture is the ADMIT audit flush.
        if calls["n"] == 1:
            raise RuntimeError("journal flush failed")
        original_flush()

    h.journal.flush = flaky_flush  # type: ignore[method-assign]
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "audit_unavailable"
    assert result.credential_used is False
    assert h.callback_calls == []
    assert h.broker._store.get_token(token.token_hash)["status"] == "ADMITTED"


def test_p11_separate_state_root_still_shares_claim_mint_authority(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    authorization, token, _outcome = capture_authorization_and_token(h)
    broker2 = Broker(
        tmp_path / "broker-other",
        h.authority,
        h.broker_registry,
        h.provider,
        h.journal,
        clock=h.clock.now,
        monotonic_clock=h.clock.monotonic,
    )
    old = broker2.with_credential(token, h.callback)
    assert old.status == "DENIED" and old.reason_code == "invalid_token"
    remint = broker2.mint(authorization)
    assert isinstance(remint, BrokerResult) and remint.status == "DENIED"
    assert remint.reason_code == "authorization_already_minted"
    assert h.callback_calls == []


def test_a9_concurrent_parent_budget_allows_only_one_admission(tmp_path: Path) -> None:
    h = make_harness(tmp_path, grant_mutator=lambda g: replace(g, max_uses=1))
    auth1, token1, _out1 = capture_authorization_and_token(h)
    proposal2, context2 = _add_run(h, "run-2", request_id="req-2", proposal_id="prop-2")
    original_mint = h.broker.mint
    original_with = h.broker.with_credential
    captured: dict[str, Any] = {}

    def mint_spy(authorization: GateDispatchAuthorization) -> Any:
        captured["auth2"] = authorization
        return original_mint(authorization)

    def with_spy(token: BrokerToken, callback: Callable[..., Any]) -> BrokerResult:
        captured["token2"] = token
        return BrokerResult("DENIED", "test_stop", False, token.authorization_id, token.token_hash)

    h.broker.mint = mint_spy  # type: ignore[method-assign]
    h.broker.with_credential = with_spy  # type: ignore[method-assign]
    try:
        second_capture = h.gate.enforce(proposal2, context2)
    finally:
        h.broker.mint = original_mint  # type: ignore[method-assign]
        h.broker.with_credential = original_with  # type: ignore[method-assign]
    assert second_capture.status == "RECONCILING"
    token2 = captured["token2"]
    barrier = threading.Barrier(2)
    results: dict[str, BrokerResult] = {}

    def worker(name: str, token: BrokerToken) -> None:
        barrier.wait()
        results[name] = h.broker.with_credential(token, h.callback)

    t1 = threading.Thread(target=worker, args=("one", token1))
    t2 = threading.Thread(target=worker, args=("two", token2))
    t1.start(); t2.start(); t1.join(); t2.join()
    assert sum(r.status == "SUCCEEDED" for r in results.values()) == 1
    assert len(h.callback_calls) == 1
    conn = sqlite3.connect(h.broker._store.db_path)
    try:
        assert conn.execute("SELECT used_count FROM broker_credential_usage WHERE credential_ref=? AND generation=?", (h.credential_ref, 1)).fetchone() == (1,)
    finally:
        conn.close()


def test_a6_lock_wait_past_expiry_yields_zero_callbacks(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=5)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.broker._admission_lock.acquire()
    result_holder: dict[str, BrokerResult] = {}

    def worker() -> None:
        result_holder["result"] = h.broker.with_credential(token, h.callback)

    thread = threading.Thread(target=worker)
    thread.start()
    h.clock.advance(10)
    h.broker._admission_lock.release()
    thread.join()
    assert result_holder["result"].status == "DENIED"
    assert result_holder["result"].reason_code in {"token_expired", "clock_or_lifetime_invalid"}
    assert h.callback_calls == []


@pytest.mark.parametrize("bad_grant", [
    lambda g: replace(g, max_uses=0),
    lambda g: replace(g, max_uses=True),
    lambda g: replace(g, generation=0),
    lambda g: replace(g, expires_at_utc=START.replace(tzinfo=None)),
    lambda g: replace(g, secret=SecretValue("")),
    lambda g: replace(g, destination="unexpected.example.test"),
])
def test_a7_malformed_grant_fails_closed_without_callback(tmp_path: Path, bad_grant: Callable[[CredentialGrant], CredentialGrant]) -> None:
    h = make_harness(tmp_path, grant_mutator=bad_grant)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert h.callback_calls == []


def test_p9_authorization_insert_failure_rolls_back_acceptance(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original_record = h.authority.record_authorization

    def failing_record(*args: Any, **kwargs: Any) -> None:
        raise BrokerDenied("authorization_envelope_mismatch")

    h.authority.record_authorization = failing_record  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    h.authority.record_authorization = original_record  # type: ignore[method-assign]
    assert outcome.status == "BLOCKED"
    assert outcome.invariant_id == "broker_authorization_failed"
    assert h.callback_calls == []
    conn = sqlite3.connect(h.store.db_path)
    try:
        claim = conn.execute("SELECT status FROM gate_dispatch_claims").fetchone()
        assert claim is None or claim[0] != "ACCEPTED"
        assert conn.execute("SELECT COUNT(*) FROM gate_dispatch_authorizations").fetchone()[0] == 0
    finally:
        conn.close()


@pytest.mark.parametrize("bad_status", [
    CredentialStatus("yes", False, 1, START + timedelta(hours=1)),  # type: ignore[arg-type]
    CredentialStatus(True, 0, 1, START + timedelta(hours=1)),  # type: ignore[arg-type]
    CredentialStatus(True, False, True, START + timedelta(hours=1)),  # type: ignore[arg-type]
    CredentialStatus(True, False, 1, START.replace(tzinfo=None)),  # type: ignore[arg-type]
])
def test_a7_malformed_credential_status_fails_closed(tmp_path: Path, bad_status: CredentialStatus) -> None:
    h = make_harness(tmp_path)
    h.provider.status_value = bad_status
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert h.callback_calls == []


def test_p10_expired_and_finished_tokens_remain_terminal_on_revoke(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.wall = token.expires_at_utc
    expired = h.broker.with_credential(token, h.callback)
    assert expired.status == "DENIED" and expired.reason_code == "token_expired"
    assert h.broker._store.get_token(token.token_hash)["status"] == "EXPIRED"
    revoke_expired = h.broker.revoke_token(token)
    assert revoke_expired.status == "DENIED" and revoke_expired.reason_code == "token_expired"
    assert h.broker._store.get_token(token.token_hash)["status"] == "EXPIRED"

    h2 = make_harness(tmp_path / "finished")
    _auth2, token2, _outcome2 = capture_authorization_and_token(h2)
    ok = h2.broker.with_credential(token2, h2.callback)
    assert ok.status == "SUCCEEDED"
    revoke_finished = h2.broker.revoke_token(token2)
    assert revoke_finished.status == "UNRESOLVED" and revoke_finished.reason_code == "already_finished"
    assert h2.broker._store.get_token(token2.token_hash)["status"] == "FINISHED"


def test_p2_always_mode_dispatched_flush_failure_blocks_before_broker_mint(tmp_path: Path) -> None:
    h = make_harness(tmp_path, fsync_policy="always")
    mint_calls: list[Any] = []
    original_mint = h.broker.mint

    def spy_mint(auth: GateDispatchAuthorization) -> Any:
        mint_calls.append(auth)
        return original_mint(auth)

    h.broker.mint = spy_mint  # type: ignore[method-assign]
    original_flush = h.journal.flush
    flushes = {"n": 0}

    def flaky_flush() -> None:
        flushes["n"] += 1
        if flushes["n"] == 2:
            raise RuntimeError("dispatched flush failed")
        original_flush()

    h.journal.flush = flaky_flush  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert outcome.invariant_id == "journal_pre_dispatch_failed"
    assert mint_calls == [] and h.callback_calls == []
    assert h.store.get("run-1").version == 1


def test_p2_stale_or_closed_authorization_denies_before_provider_fetch(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original_mint = h.broker.mint
    captured: list[GateDispatchAuthorization] = []

    def capture_only(authorization: GateDispatchAuthorization) -> BrokerResult:
        captured.append(authorization)
        return BrokerResult("DENIED", "test_stop", False, authorization.authorization_id, None)

    h.broker.mint = capture_only  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    h.broker.mint = original_mint  # type: ignore[method-assign]
    assert outcome.status == "RECONCILING" and len(captured) == 1
    assert h.provider.fetch_refs == []
    h.gate._policy_version = "v2"
    stale = h.broker.mint(captured[0])
    assert isinstance(stale, BrokerResult) and stale.status == "DENIED"
    assert stale.reason_code == "policy_version_mismatch"
    assert h.provider.fetch_refs == []

    h2 = make_harness(tmp_path / "closed")
    original_mint2 = h2.broker.mint
    captured2: list[GateDispatchAuthorization] = []

    def capture_only2(authorization: GateDispatchAuthorization) -> BrokerResult:
        captured2.append(authorization)
        return BrokerResult("DENIED", "test_stop", False, authorization.authorization_id, None)

    h2.broker.mint = capture_only2  # type: ignore[method-assign]
    h2.gate.enforce(h2.proposal, h2.context)
    h2.broker.mint = original_mint2  # type: ignore[method-assign]
    h2.store.compare_and_swap("run-1", 1, {"phase": "closed"}, "orchestrator")
    closed = h2.broker.mint(captured2[0])
    assert isinstance(closed, BrokerResult) and closed.status == "DENIED"
    assert closed.reason_code == "run_inactive"
    assert h2.provider.fetch_refs == []


def test_p1_credential_access_hands_callback_redacted_secret_wrapper(tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def callback(request: Any, access: CredentialAccess) -> Any:
        def operation(secret: Any) -> Any:
            seen["type"] = type(secret)
            seen["repr"] = repr(secret)
            seen["str"] = str(secret)
            seen["length"] = secret.use(len)
            return {"length": seen["length"]}

        return access.use(operation)

    h = make_harness(tmp_path, callback=callback)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert seen["type"] is SecretValue
    assert SECRET not in seen["repr"] and SECRET not in seen["str"]
    assert seen["length"] == len(SECRET)


def test_a6_expired_token_denies_before_provider_fetch(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.wall = token.expires_at_utc
    h.provider.fetch_refs.clear()
    h.provider.status_refs.clear()
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "token_expired"
    assert h.provider.fetch_refs == [] and h.provider.status_refs == []
    assert h.callback_calls == []


# --- Independent review 20261217T040413Z-e4c634b remediation ---

def test_b1_final_provider_status_delay_denies_before_callback(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=5)
    _auth, token, _outcome = capture_authorization_and_token(h)
    calls = {"n": 0}

    def status_hook() -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            h.clock.advance(10)

    h.provider.status_hook = status_hook
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.credential_used is False
    assert result.reason_code == "final_authority_check_failed"
    assert h.callback_calls == []
    assert h.broker._store.get_token(token.token_hash)["status"] == "ADMITTED"
    conn = sqlite3.connect(h.broker._store.db_path)
    try:
        assert conn.execute(
            "SELECT used_count FROM broker_credential_usage WHERE credential_ref=? AND generation=?",
            (h.credential_ref, 1),
        ).fetchone() == (1,)
    finally:
        conn.close()


def test_b1_final_provider_status_delay_through_gate_reconciles_without_commit(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=5)
    calls = {"n": 0}

    def status_hook() -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            h.clock.advance(10)

    h.provider.status_hook = status_hook
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert h.callback_calls == []
    assert h.store.get("run-1").version == 1


@pytest.mark.parametrize("lookup", ["policy", "run"])
def test_b1_final_policy_or_run_lookup_delay_denies_before_callback(tmp_path: Path, lookup: str) -> None:
    h = make_harness(tmp_path, max_ttl=5)
    _auth, token, _outcome = capture_authorization_and_token(h)
    calls = {"n": 0}

    if lookup == "policy":
        original = h.authority.current_policy_version

        def wrapped_policy() -> str:
            calls["n"] += 1
            if calls["n"] == 2:
                h.clock.advance(10)
            return original()

        h.authority.current_policy_version = wrapped_policy  # type: ignore[method-assign]
    else:
        original_run = h.authority.is_run_active

        def wrapped_run(run_id: str) -> bool:
            calls["n"] += 1
            if calls["n"] == 2:
                h.clock.advance(10)
            return original_run(run_id)

        h.authority.is_run_active = wrapped_run  # type: ignore[method-assign]

    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "final_authority_check_failed"
    assert result.credential_used is False and h.callback_calls == []
    assert h.broker._store.get_token(token.token_hash)["status"] == "ADMITTED"


def test_b1_final_monotonic_rollback_denies_before_callback(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=30)
    _auth, token, _outcome = capture_authorization_and_token(h)
    calls = {"n": 0}

    def status_hook() -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            h.clock.mono -= 1

    h.provider.status_hook = status_hook
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "final_authority_check_failed"
    assert result.credential_used is False and h.callback_calls == []


def test_b2_validate_expiry_then_wall_rollback_cannot_revive_token(tmp_path: Path) -> None:
    h = make_harness(
        tmp_path,
        max_ttl=30,
        grant_mutator=lambda g: replace(g, expires_at_utc=START + timedelta(seconds=10)),
    )
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.advance(10)
    expired = h.broker.validate(token)
    assert expired.status == "DENIED" and expired.reason_code == "token_expired"
    assert h.broker._store.get_token(token.token_hash)["status"] == "ISSUED"
    h.clock.wall = h.clock.wall - timedelta(seconds=5)
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED"
    assert result.reason_code in {"token_expired", "clock_or_lifetime_invalid"}
    assert h.callback_calls == []


def test_b2_wall_rollback_after_prior_later_observation_denies(tmp_path: Path) -> None:
    h = make_harness(tmp_path, max_ttl=30)
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.advance(1)
    assert h.broker.validate(token).status == "SUCCEEDED"
    h.clock.wall = h.clock.wall - timedelta(seconds=0.5)
    rolled_back = h.broker.validate(token)
    assert rolled_back.status == "DENIED" and rolled_back.reason_code == "clock_or_lifetime_invalid"
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "clock_or_lifetime_invalid"
    assert h.callback_calls == []


def test_b2_effective_monotonic_lifetime_shorter_than_max_ttl_denies(tmp_path: Path) -> None:
    h = make_harness(
        tmp_path,
        max_ttl=30,
        grant_mutator=lambda g: replace(g, expires_at_utc=START + timedelta(seconds=10)),
    )
    _auth, token, _outcome = capture_authorization_and_token(h)
    h.clock.mono += 10
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "DENIED" and result.reason_code == "token_expired"
    assert h.callback_calls == []


def test_b3_broker_token_serialization_guards_and_no_raw_token_leak(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    _auth, token, _outcome = capture_authorization_and_token(h)
    raw = token._raw_for_broker()
    assert raw not in repr(token) and raw not in str(token)
    with pytest.raises(TypeError):
        pickle.dumps(token)
    with pytest.raises(TypeError):
        token.__getstate__()
    with pytest.raises(TypeError):
        token.__reduce__()
    with pytest.raises(TypeError):
        copy.copy(token)
    with pytest.raises(TypeError):
        copy.deepcopy(token)
    serialized_default = json.dumps(token, default=str)
    assert raw not in serialized_default
    result = h.broker.with_credential(token, h.callback)
    assert result.status == "SUCCEEDED" and len(h.callback_calls) == 1
    assert raw not in repr(result)
    assert raw not in json.dumps(result.__dict__, default=str)
    assert raw not in _journal_text(h)

    h2 = make_harness(tmp_path / "gate")
    captured: list[BrokerToken] = []
    original_with = h2.broker.with_credential

    def spy_with(token_obj: BrokerToken, callback: Callable[..., Any]) -> BrokerResult:
        captured.append(token_obj)
        return original_with(token_obj, callback)

    h2.broker.with_credential = spy_with  # type: ignore[method-assign]
    outcome = h2.gate.enforce(h2.proposal, h2.context)
    assert outcome.status == "DISPATCHED" and len(captured) == 1
    raw2 = captured[0]._raw_for_broker()
    assert raw2 not in json.dumps(outcome.__dict__, default=str)
    assert raw2 not in _journal_text(h2)
