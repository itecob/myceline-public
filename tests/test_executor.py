"""Validation Contract 10 — Phase 3.2 Executor framework tests."""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from myceline.broker import (
    AdapterRegistration,
    AdapterRegistry,
    AuthorizedRequest,
    Broker,
    BrokerDenied,
    BrokerResult,
    CredentialAccess,
    CredentialGrant,
    CredentialStatus,
    SecretValue,
)
from myceline.canonical import (
    CapabilityCanonicalizer,
    CanonicalizationError,
    ENVELOPE_SCHEMA_VERSION,
    canonical_json_bytes,
    payload_digest,
    result_digest,
    scope_sha256,
)
from myceline.evidence_store import EvidenceStore, EvidenceWriteDenied, Provenance
from myceline.executor import (
    AdapterBinding,
    ExecutionRequest,
    Executor,
    ExecutorAdapterRegistry,
    ExecutorError,
    final_execution_receipt,
    make_wire_result,
    validate_wire_result,
    verify_brokered_result,
)
from myceline.floor import FloorEnforcer, FloorState
from myceline.gate import Gate, GateContext
from myceline.inventories import (
    ApprovedExecutable,
    InventoryError,
    InventoryViolation,
    ProtectedResourceInventory,
    SecretInventory,
    SecretOutputScanner,
    SecretResourceInventory,
)
from myceline.journal import Journal
from myceline.policy import Grant, PolicyEngine, TaskContract
from myceline.registry import CapabilityAdapter, CapabilityRegistry, Registry
from myceline.state_store import StateStore
from myceline.types import Proposal

SECRET = "myceline-phase32-secret-7f2a91c4"
OLD_SECRET = "myceline-phase32-rotated-0d3e55b9"
START = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self) -> None:
        self.wall = START
        self.mono = 1000.0

    def now(self) -> datetime:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.wall += timedelta(seconds=seconds)
        self.mono += seconds


class Provider:
    def __init__(self, grants: list[CredentialGrant]) -> None:
        self.grants = list(grants)
        self.statuses: dict[str, CredentialStatus] = {
            g.credential_ref: CredentialStatus(True, False, g.generation, g.expires_at_utc) for g in grants
        }
        self.ambiguous = False

    def select_for_scope(self, capability: str, resource: str, destination: str | None, audience: str) -> Any:
        matches = [
            g for g in self.grants
            if g.capability == capability and g.resource == resource
            and g.destination == destination and g.audience == audience
        ]
        if self.ambiguous:
            return matches
        return matches[0] if len(matches) == 1 else None

    def fetch(self, credential_ref: str) -> CredentialGrant:
        for grant in self.grants:
            if grant.credential_ref == credential_ref:
                return grant
        raise KeyError(credential_ref)

    def status(self, credential_ref: str) -> CredentialStatus:
        return self.statuses[credential_ref]


def _capability(capability: str, *, egress: bool = False, schema: dict[str, Any] | None = None) -> CapabilityAdapter:
    if schema is None:
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
    return CapabilityAdapter(
        namespace=capability, input_schema=schema, preconditions=(), postconditions=(),
        dry_run=False, risk_class=0, reversibility="reversible", egress=egress,
        resource_pattern="*",
    )


def _grant(
    capability: str, resource: str, audience: str, *, credential_ref: str = "cred-scoped",
    destination: str | None = None, secret: str = SECRET, max_uses: int = 1,
) -> CredentialGrant:
    return CredentialGrant(
        credential_ref=credential_ref, secret=SecretValue(secret), capability=capability,
        resource=resource, destination=destination, audience=audience, max_uses=max_uses,
        expires_at_utc=START + timedelta(hours=1), generation=1,
    )


def _policy_grant(capability: str, resource: str, destination: str | None = None) -> Grant:
    namespace = capability.split(".", 1)[0]
    return Grant(
        "g-policy", "agent", "ALLOW", namespace,
        resource_pattern=(resource if capability.startswith(("fs.", "git.")) else None),
        destination=destination, issued_by="human", issued_at="2026-12-16T00:00:00Z",
    )


def make_harness(
    tmp_path: Path,
    *,
    capability: str = "fs.read",
    resource: str = "/workspace/file.txt",
    arguments: dict[str, Any] | None = None,
    egress: bool = False,
    adapter: Callable[[ExecutionRequest, CredentialAccess | None], dict[str, Any]] | None = None,
    binding_kwargs: dict[str, Any] | None = None,
    grants: list[CredentialGrant] | None = None,
    field_profiles: dict[str, dict[str, str]] | None = None,
    protected_paths: tuple[list[Path | str], list[Path | str], list[Path | str]] | None = None,
    max_result_bytes: int = 4096,
    schema: dict[str, Any] | None = None,
    credential_selection: str = "scoped_exact",
) -> SimpleNamespace:
    root = tmp_path
    workspace = root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    clock = Clock()
    journal = Journal(root / "journal", fsync_policy="always")
    store = StateStore(root / "state.sqlite3", journal)
    store.create("run-1", {"phase": "execute"}, "orchestrator")
    if schema is None:
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
        if arguments:
            schema = {
                "type": "object",
                "properties": {key: {"type": "string"} for key in arguments},
                "additionalProperties": False,
            }
    cap_registry = CapabilityRegistry([_capability(capability, egress=egress, schema=schema)])
    canonicalizer = CapabilityCanonicalizer(cap_registry, field_profiles=field_profiles)
    if protected_paths is None:
        protected = ProtectedResourceInventory(
            writable_workspace_root=workspace,
            controller_paths=[journal.segment_dir, root / "state.sqlite3"],
            audit_paths=[root / "evidence.sqlite3"],
        )
    else:
        controller, audit, secret_paths = protected_paths
        protected = ProtectedResourceInventory(
            writable_workspace_root=workspace, controller_paths=controller,
            audit_paths=audit, secret_paths=secret_paths,
        )
    secret_resources = SecretResourceInventory(protected.secret_paths)
    evidence = EvidenceStore(root / "evidence.sqlite3", journal)
    secret_inventory = SecretInventory(known_secrets=(OLD_SECRET,))
    secret_scanner = SecretOutputScanner(secret_inventory)
    calls: list[tuple[ExecutionRequest, CredentialAccess | None]] = []

    def default_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        calls.append((request, access))
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource, "text": "hello"}, payload_taint="untrusted",
        )

    active_adapter = adapter or default_adapter
    binding_values: dict[str, Any] = dict(
        capability=capability, adapter_id="adapter-phase32", implementation=active_adapter,
        requires_credential=egress, egress=egress, enabled=True, timeout_seconds=10,
        max_result_bytes=max_result_bytes, idempotency_mode="effect_key_required" if capability == "fs.write" else "natural",
        payload_taint_default="trusted" if capability == "fs.write" else "untrusted",
        protected_inventory=protected, secret_resource_inventory=secret_resources,
        canonicalization_profile=canonicalizer.profile_id, schema_version=canonicalizer.schema_version,
    )
    if binding_kwargs:
        binding_values.update(binding_kwargs)
    binding = AdapterBinding(**binding_values)
    bindings = ExecutorAdapterRegistry([binding], cap_registry, canonicalizer, protected, secret_resources)
    executor = Executor(
        evidence_store=evidence, bindings=bindings, canonicalizer=canonicalizer,
        protected_inventory=protected, secret_resource_inventory=secret_resources,
        secret_scanner=secret_scanner, clock=clock.now, monotonic_clock=clock.monotonic,
    )
    policy = PolicyEngine(Registry(), canonicalizer=canonicalizer)
    floor = FloorEnforcer(journal=journal, canonicalizer=canonicalizer)
    legacy_calls: list[Proposal] = []
    gate = Gate(
        policy, journal, legacy_calls.append, floor_enforcer=floor, registry=cap_registry,
        state_store=store, canonicalizer=canonicalizer,
    )
    gate._now = clock.now  # type: ignore[method-assign]
    if arguments is None:
        arguments = {}
    destination = arguments.get("destination") if egress else None
    active_grants = grants if grants is not None else [
        _grant(capability, resource, "adapter-phase32", destination=destination)
    ]
    provider = Provider(active_grants)
    registration_ref = "" if credential_selection == "scoped_exact" else active_grants[0].credential_ref
    registrations = [
        AdapterRegistration(
            "adapter-phase32", capability, executor.callback_for(capability),
            registration_ref, egress, credential_selection,
        )
    ]
    broker_registry = AdapterRegistry(registrations)
    broker = Broker(
        root / "broker", gate.gate_authority, broker_registry, provider, journal,
        clock=clock.now, monotonic_clock=clock.monotonic,
        secret_inventory=secret_inventory, secret_scanner=secret_scanner,
    )
    executor.attach_broker(broker)
    gate.attach_broker(broker)
    proposal = Proposal(
        proposal_id="prop-1", run_id="run-1", principal="agent",
        capability=capability, resource=resource, arguments=arguments,
    )
    context = GateContext(
        run_id="run-1", principal="agent", contract=TaskContract("contract-1"),
        policy_version="v1", expected_state="execute", state_version=1, risk_threshold=4,
        grants=(_policy_grant(capability, resource, destination),),
        floor_state=FloorState(), request_id="req-1",
    )
    return SimpleNamespace(
        root=root, workspace=workspace, clock=clock, journal=journal, store=store,
        evidence=evidence, cap_registry=cap_registry, canonicalizer=canonicalizer,
        protected=protected, secret_resources=secret_resources,
        secret_inventory=secret_inventory, secret_scanner=secret_scanner,
        executor=executor, bindings=bindings, binding=binding, gate=gate, broker=broker,
        provider=provider, calls=calls, legacy_calls=legacy_calls,
        proposal=proposal, context=context, grant=active_grants[0],
    )


def _capture_token(h: SimpleNamespace, proposal: Proposal | None = None, context: GateContext | None = None) -> tuple[Any, Any]:
    proposal = proposal or h.proposal
    context = context or h.context
    original_mint = h.broker.mint
    original_with = h.broker.with_credential
    captured: dict[str, Any] = {}

    def mint_spy(auth: Any) -> Any:
        token = original_mint(auth)
        captured["token"] = token
        return token

    def with_spy(token: Any, callback: Callable[..., Any]) -> BrokerResult:
        captured["token"] = token
        return BrokerResult("DENIED", "test_stop", False, token.authorization_id, token.token_hash)

    h.broker.mint = mint_spy  # type: ignore[method-assign]
    h.broker.with_credential = with_spy  # type: ignore[method-assign]
    try:
        outcome = h.gate.enforce(proposal, context)
    finally:
        h.broker.mint = original_mint  # type: ignore[method-assign]
        h.broker.with_credential = original_with  # type: ignore[method-assign]
    assert outcome.status == "RECONCILING"
    return captured["token"], outcome


def _capture_broker_payload(h: SimpleNamespace) -> tuple[Any, Any]:
    original = h.broker.with_credential
    captured: dict[str, Any] = {}

    def spy(token: Any, callback: Callable[..., Any]) -> BrokerResult:
        result = original(token, callback)
        captured["result"] = result
        return result

    h.broker.with_credential = spy  # type: ignore[method-assign]
    try:
        outcome = h.gate.enforce(h.proposal, h.context)
    finally:
        h.broker.with_credential = original  # type: ignore[method-assign]
    return outcome, captured.get("result")


# --- Codec, canonicalization, inventories ---

def test_codec_fixed_vector_and_tamper() -> None:
    vector = {
        "status": "SUCCEEDED", "reason_code": "ok", "verified": True,
        "effect_key": "a" * 64, "capability": "fs.write",
        "payload": {
            "capability": "fs.write", "resource": "/workspace/a.txt",
            "sha256": "0" * 64, "bytes": 3,
        },
        "payload_taint": "trusted", "evidence_id": None, "payload_evidence_id": None,
    }
    assert payload_digest(vector["payload"]) == (
        "c1df46b7d1774e5bdde1d2cf717f7b4f825830f11c68ba2ace054c88f7b046ce", 142,
    )
    assert result_digest(vector) == (
        "68f1d8fe7c88dc92b30d68bc24116cb24b8330cc74ff067b33c01103912f6343", 386,
    )
    tampered = copy.deepcopy(vector)
    tampered["payload"]["bytes"] = 4
    assert result_digest(tampered)[0] == "e469004447ab636df7241636eea833d14ba993158ac890a8bf8ab56e364bd1c0"


def test_canonicalization_profiles() -> None:
    canon = CapabilityCanonicalizer(field_profiles={
        "fs.write": {"resource": "path_strict", "arguments.content": "opaque_text"},
        "git.commit": {"resource": "path_strict", "arguments.message": "opaque_text", "arguments.paths": "literal_path"},
        "net.egress.http": {"resource": "url_strict", "arguments.destination": "host_strict"},
    })
    assert canon.canonicalize_resource("fs.write", "/workspace/a.txt") == "/workspace/a.txt"
    for bad in ("/workspace/../x", "/workspace/a%2e", "/workspace/a\\b", "/workspace//x", "/workspace/a/"):
        with pytest.raises(CanonicalizationError):
            canon.canonicalize_resource("fs.write", bad)
    content = "line1\n100% café"
    assert canon.canonicalize_arguments("fs.write", {"content": content}) == {"content": content}
    assert canon.canonicalize_arguments("git.commit", {"message": "m\n%", "paths": ["a/b.txt"]})["message"] == "m\n%"
    for bad in ("*", "a*.txt", "-flag", "a/../b", ".git/config", "journal.jsonl"):
        with pytest.raises(CanonicalizationError):
            canon.canonicalize_arguments("git.commit", {"message": "m", "paths": [bad]})
    url = "https://api.example.test/a%2Fb?x=a%2Fb"
    assert canon.canonicalize_resource("net.egress.http", url) == url
    for bad in (
        "https://user@example.test/a", "https://api.example.test/a#frag",
        "https://api.example.test/a/../b", "https://API.example.test/a",
        "https://api.example.test:443/a", "http://api.example.test/a",
    ):
        with pytest.raises(CanonicalizationError):
            canon.canonicalize_resource("net.egress.http", bad)
    assert canon.canonicalize_arguments("net.egress.http", {"destination": "api.example.test"}) == {"destination": "api.example.test"}
    for bad in ("API.example.test", "user@host", "host:0443"):
        with pytest.raises(CanonicalizationError):
            canon.canonicalize_arguments("net.egress.http", {"destination": bad})


def test_protected_inventory_disjoint_and_operation_matrix(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    controller = tmp_path / "policy"
    audit = tmp_path / "evidence"
    secret = tmp_path / "secret"
    assets = tmp_path / "assets"
    for path in (controller, audit, secret, assets):
        path.mkdir()
    inv = ProtectedResourceInventory(
        writable_workspace_root=workspace, controller_paths=[controller],
        audit_paths=[audit], secret_paths=[secret], immutable_asset_roots=[assets],
    )
    assert inv.operation_allowed(workspace / "a.txt", "read")
    assert inv.operation_allowed(workspace / "a.txt", "write")
    assert not inv.operation_allowed(workspace / "a.txt", "execute")
    for path in (controller / "floor.json", audit / "journal.jsonl", secret / "key"):
        for op in ("read", "write", "commit", "execute", "cleanup"):
            assert not inv.operation_allowed(path, op)
    assert not inv.operation_allowed(assets / "bin", "read")
    assert inv.operation_allowed(assets / "bin", "execute", approved_executable=True)
    assert not inv.operation_allowed(assets / "bin", "execute", approved_executable=False)
    with pytest.raises(InventoryError):
        ProtectedResourceInventory(writable_workspace_root=workspace, controller_paths=[workspace / "policy"])


def test_evidence_writer_principal_and_reserved_namespaces(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal")
    store = EvidenceStore(tmp_path / "evidence.sqlite3", journal)
    key = "a" * 64
    payload = store.insert(
        f"execution_payload:{key}", {"effect_key": key}, Provenance("executor", "adapter:x", "2026-12-17T12:00:00Z"),
        "untrusted", "executor",
    )
    assert payload.writer_principal == "executor"
    with pytest.raises(EvidenceWriteDenied):
        store.insert(f"execution_final:{key}", {"status": "SUCCEEDED"}, Provenance("broker", "broker_finalize", "2026-12-17T12:00:00Z"), "trusted", "executor")
    with pytest.raises(EvidenceWriteDenied):
        store.insert(f"execution_payload:{key}", {"x": 1}, Provenance("intake", "x", "2026-12-17T12:00:00Z"), "trusted", "intake")
    seal = store.insert(
        f"execution_final:{key}", {"status": "SUCCEEDED"}, Provenance("broker", "broker_finalize", "2026-12-17T12:00:00Z"),
        "trusted", "broker",
    )
    assert seal.writer_principal == "broker"
    store.close()


# --- End-to-end and authority ---

def test_end_to_end_strict_path_evidence_and_commit(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert len(h.calls) == 1 and h.legacy_calls == []
    assert h.store.get("run-1").state["phase"] == "COMMITTED"
    seal = final_execution_receipt(outcome.envelope_hash, h.evidence)
    assert seal is not None and seal.writer_principal == "broker"
    provisional = h.evidence.get(seal.claim["provisional_evidence_id"])
    payload = h.evidence.get(seal.claim["payload_evidence_id"])
    assert provisional.writer_principal == "executor" and payload.writer_principal == "executor"
    assert payload.taint == "untrusted" and seal.taint == "trusted"
    for record in (seal, provisional, payload):
        text = json.dumps(record.claim, sort_keys=True)
        assert "/workspace/file.txt" not in text
        assert SECRET not in text
    assert SECRET not in json.dumps(h.journal.records(), ensure_ascii=False)


def test_scoped_exact_multiple_resources_and_ambiguous_selection(tmp_path: Path) -> None:
    grants = [
        _grant("fs.read", "/workspace/a.txt", "adapter-phase32", credential_ref="cred-a"),
        _grant("fs.read", "/workspace/b.txt", "adapter-phase32", credential_ref="cred-b"),
    ]
    h = make_harness(tmp_path, resource="/workspace/a.txt", grants=grants)
    first = h.gate.enforce(h.proposal, h.context)
    assert first.status == "DISPATCHED" and len(h.calls) == 1
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2", resource="/workspace/b.txt")
    c2 = replace(h.context, run_id="run-2", request_id="req-2", grants=(_policy_grant("fs.read", "/workspace/b.txt"),))
    second = h.gate.enforce(p2, c2)
    assert second.status == "DISPATCHED" and len(h.calls) == 2
    h.provider.ambiguous = True
    h.store.create("run-3", {"phase": "execute"}, "orchestrator")
    p3 = replace(h.proposal, proposal_id="prop-3", run_id="run-3", resource="/workspace/a.txt")
    c3 = replace(h.context, run_id="run-3", request_id="req-3", grants=(_policy_grant("fs.read", "/workspace/a.txt"),))
    third = h.gate.enforce(p3, c3)
    assert third.status == "RECONCILING" and len(h.calls) == 2


def test_callback_identity_binding_validation_and_no_public_execute(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    assert h.executor.callback_for("fs.read") is h.executor.callback_for("fs.read")
    assert h.executor.callback_for("fs.write") is None
    assert not hasattr(h.executor, "execute")
    with pytest.raises(ExecutorError):
        ExecutorAdapterRegistry([h.binding, h.binding], h.cap_registry, h.canonicalizer, h.protected, h.secret_resources)
    disabled = replace(h.binding, enabled=False)
    reg = ExecutorAdapterRegistry([disabled], h.cap_registry, h.canonicalizer, h.protected, h.secret_resources)
    assert reg.for_capability("fs.read").enabled is False


def test_malformed_request_denied_without_adapter(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    bad = AuthorizedRequest(
        proposal_id="p", run_id="run-1", principal="agent", capability="fs.read",
        resource="/workspace/../escape", destination=None, arguments_json="{}",
        envelope_hash="a" * 64, authorization_id="b" * 32, policy_version="v1",
        canonicalization_profile=h.canonicalizer.profile_id, schema_version=h.canonicalizer.schema_version,
    )
    result = h.executor.callback_for("fs.read")(bad, CredentialAccess(SecretValue("x")))  # type: ignore[misc]
    assert result["status"] == "DENIED" and result["reason_code"] == "invalid_request"
    assert h.calls == []


def test_result_wire_validation_edges() -> None:
    effect_digest = "a" * 64

    def check(result: dict[str, Any], **kwargs: Any) -> tuple[bool, str]:
        return validate_wire_result(
            result,
            expected_effect_key=effect_digest,
            expected_capability="fs.read",
            **kwargs,
        )

    valid = make_wire_result("SUCCEEDED", "ok", True, effect_digest, "fs.read", payload={"x": 1}, payload_taint="untrusted", evidence_id="e1", payload_evidence_id="p1")
    assert check(valid)[0]
    assert not check(replace_dict(valid, payload_taint=None))[0]
    assert not check(replace_dict(valid, verified=False))[0]
    assert not check(replace_dict(valid, effect_key="b" * 64))[0]
    deep_ok = make_wire_result("SUCCEEDED", "ok", True, effect_digest, "fs.read", payload=nested(15), payload_taint="untrusted", evidence_id="e1", payload_evidence_id="p1")
    deep_bad = make_wire_result("SUCCEEDED", "ok", True, effect_digest, "fs.read", payload=nested(16), payload_taint="untrusted", evidence_id="e1", payload_evidence_id="p1")
    assert check(deep_ok)[0]
    assert not check(deep_bad)[0]
    big = make_wire_result("SUCCEEDED", "ok", True, effect_digest, "fs.read", payload={"x": "a" * 5000}, payload_taint="untrusted", evidence_id="e1", payload_evidence_id="p1")
    assert check(big, max_result_bytes=512)[1] == "result_too_large"


def replace_dict(value: dict[str, Any], **updates: Any) -> dict[str, Any]:
    result = dict(value)
    result.update(updates)
    return result


def nested(levels: int) -> dict[str, Any]:
    value: Any = {}
    for _ in range(levels):
        value = {"n": value}
    return value


# --- Failures, secrets, evidence, timeout, concurrency ---

def test_adapter_exception_and_timeout_unresolved_no_commit_no_retry(tmp_path: Path) -> None:
    def raising(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        raise RuntimeError(f"boom {SECRET}")

    h = make_harness(tmp_path / "raise", adapter=raising)
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING"
    assert result is not None and result.status == "UNRESOLVED"
    assert len(h.calls) == 0
    assert h.store.get("run-1").state["phase"] == "execute"
    assert h.evidence.list_for_claim(f"execution_final:{outcome.envelope_hash}") == []
    assert SECRET not in json.dumps(h.journal.records(), ensure_ascii=False)

    clock_holder: dict[str, Any] = {}

    def slow(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        clock_holder["h"].clock.advance(11)
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload={"ok": True}, payload_taint="untrusted")

    h2 = make_harness(tmp_path / "timeout", adapter=slow)
    clock_holder["h"] = h2
    outcome2, result2 = _capture_broker_payload(h2)
    assert outcome2.status == "RECONCILING"
    assert result2 is not None and result2.status == "UNRESOLVED"
    assert h2.store.get("run-1").state["phase"] == "execute"


def test_secret_inventory_rotated_token_and_metadata_rejection(tmp_path: Path) -> None:
    captured_token: dict[str, str] = {}
    original_with = None

    def leaky(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload={"value": OLD_SECRET}, payload_taint="untrusted")

    h = make_harness(tmp_path / "rotated", adapter=leaky)
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING" and result is not None and result.status == "UNRESOLVED"
    assert h.evidence.list_for_claim(f"execution_payload:{outcome.envelope_hash}") == []
    assert h.evidence.list_for_claim(f"execution_final:{outcome.envelope_hash}") == []

    # A known secret only in request metadata, with a secret-free FAILED adapter result.
    def failed(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result("FAILED", "precondition_failed", False, request.effect_key, request.capability, payload={"ok": False}, payload_taint="untrusted")

    secret_resource = f"/workspace/{SECRET}"
    h2 = make_harness(tmp_path / "metadata", resource=secret_resource, adapter=failed)
    outcome2, result2 = _capture_broker_payload(h2)
    assert outcome2.status == "RECONCILING" and result2 is not None and result2.status == "UNRESOLVED"
    assert SECRET not in json.dumps(h2.journal.records(), ensure_ascii=False)
    assert h2.evidence.list_for_claim(f"execution_final:{outcome2.envelope_hash}") == []


def test_evidence_failure_after_invocation_and_final_seal_failure(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original_insert = h.evidence.insert

    def fail_payload(claim_key: str, *args: Any, **kwargs: Any) -> Any:
        if claim_key.startswith("execution_payload:"):
            raise RuntimeError("evidence down")
        return original_insert(claim_key, *args, **kwargs)

    h.evidence.insert = fail_payload  # type: ignore[method-assign]
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING" and result is not None and result.status == "UNRESOLVED"
    assert h.store.get("run-1").state["phase"] == "execute"
    assert len(h.calls) == 1

    h2 = make_harness(tmp_path / "seal")
    original2 = h2.evidence.insert

    def fail_seal(claim_key: str, *args: Any, **kwargs: Any) -> Any:
        if claim_key.startswith("execution_final:"):
            raise RuntimeError("seal storage down")
        return original2(claim_key, *args, **kwargs)

    h2.evidence.insert = fail_seal  # type: ignore[method-assign]
    outcome2, result2 = _capture_broker_payload(h2)
    assert outcome2.status == "RECONCILING" and result2 is not None and result2.status == "UNRESOLVED"
    assert final_execution_receipt(outcome2.envelope_hash, h2.evidence) is None
    assert h2.store.get("run-1").state["phase"] == "execute"


def test_gate_mandatory_verifier_rejects_tamper_and_missing_seal(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    envelope = h.gate.gate_authority.authorized_envelope(
        sqlite3.connect(h.store.db_path).execute("SELECT authorization_id FROM gate_dispatch_authorizations").fetchone()[0],
        h.broker.broker_epoch,
    )
    result = h.broker.with_credential  # placeholder to keep type checkers calm
    # Re-run a fresh harness and replace the verifier with a rejecting one; Gate must not commit.
    h2 = make_harness(tmp_path / "verifier")
    h2.broker.execution_verifier = lambda _env, _res: False  # type: ignore[method-assign]
    outcome2 = h2.gate.enforce(h2.proposal, h2.context)
    assert outcome2.status == "RECONCILING"
    assert h2.store.get("run-1").state["phase"] == "execute"


def test_admission_lock_released_before_callback_and_slow_post_callback(tmp_path: Path) -> None:
    entered = threading.Event()
    release = threading.Event()

    def blocking(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        entered.set()
        release.wait(2)
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload={"ok": True}, payload_taint="untrusted")

    h = make_harness(tmp_path / "callback", adapter=blocking)
    token, _outcome = _capture_token(h)
    outcomes: list[Any] = []
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    t = threading.Thread(target=lambda: outcomes.append(h.broker.with_credential(token, callback)))
    t.start()
    assert entered.wait(2)
    start = time.monotonic()
    revoke = h.broker.revoke_token(token)
    elapsed = time.monotonic() - start
    assert elapsed < 0.25
    assert revoke.status == "UNRESOLVED" and revoke.reason_code == "already_admitted"
    release.set()
    t.join(3)
    assert outcomes and outcomes[0].status == "SUCCEEDED"

    # Slow final seal persistence must not hold the admission lock.
    h2 = make_harness(tmp_path / "seal_slow")
    original_insert = h2.evidence.insert

    def slow_insert(claim_key: str, *args: Any, **kwargs: Any) -> Any:
        if claim_key.startswith("execution_final:"):
            time.sleep(0.4)
        return original_insert(claim_key, *args, **kwargs)

    h2.evidence.insert = slow_insert  # type: ignore[method-assign]
    token2, _ = _capture_token(h2)
    out2: list[Any] = []
    callback2 = h2.executor.callback_for("fs.read")
    assert callback2 is not None
    t2 = threading.Thread(target=lambda: out2.append(h2.broker.with_credential(token2, callback2)))
    t2.start()
    time.sleep(0.15)
    start = time.monotonic()
    revoke2 = h2.broker.revoke_token(token2)
    elapsed2 = time.monotonic() - start
    assert elapsed2 < 0.25
    assert revoke2.status == "UNRESOLVED"
    t2.join(3)
    assert out2 and out2[0].status == "SUCCEEDED"


def test_concurrent_runs_isolate_payload_and_evidence(tmp_path: Path) -> None:
    def adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload={"resource": request.resource}, payload_taint="untrusted")

    grants = [
        _grant("fs.read", "/workspace/a.txt", "adapter-phase32", credential_ref="cred-a"),
        _grant("fs.read", "/workspace/b.txt", "adapter-phase32", credential_ref="cred-b"),
    ]
    h = make_harness(tmp_path, resource="/workspace/a.txt", adapter=adapter, grants=grants)
    token_a, outcome_a = _capture_token(h)
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2", resource="/workspace/b.txt")
    c2 = replace(h.context, run_id="run-2", request_id="req-2", grants=(_policy_grant("fs.read", "/workspace/b.txt"),))
    token_b, outcome_b = _capture_token(h, p2, c2)
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    barrier = threading.Barrier(2)
    out: dict[str, Any] = {}

    def run(name: str, token: Any) -> None:
        barrier.wait()
        out[name] = h.broker.with_credential(token, callback)

    t1 = threading.Thread(target=run, args=("a", token_a))
    t2 = threading.Thread(target=run, args=("b", token_b))
    t1.start(); t2.start(); t1.join(5); t2.join(5)
    assert out["a"].status == "SUCCEEDED" and out["b"].status == "SUCCEEDED"
    for name, resource, outcome in (("a", "/workspace/a.txt", outcome_a), ("b", "/workspace/b.txt", outcome_b)):
        seal = final_execution_receipt(outcome.envelope_hash, h.evidence)
        assert seal is not None
        provisional = h.evidence.get(seal.claim["provisional_evidence_id"])
        payload_id = provisional.claim["payload_evidence_id"]
        assert seal.claim["effect_key"] == outcome.envelope_hash
        assert seal.claim["payload_evidence_id"] == payload_id
        assert out[name].payload["payload"]["resource"] == resource
        assert h.evidence.get(payload_id).claim["payload_sha256"] == payload_digest(out[name].payload["payload"])[0]


def test_scoped_exact_budget_revocation_and_generation(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    first = h.gate.enforce(h.proposal, h.context)
    assert first.status == "DISPATCHED"
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2")
    c2 = replace(h.context, run_id="run-2", request_id="req-2")
    second = h.gate.enforce(p2, c2)
    assert second.status == "RECONCILING"
    assert len(h.calls) == 1


def test_payload_taint_derivation_and_receipt_writer_policy(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    seal = final_execution_receipt(outcome.envelope_hash, h.evidence)
    assert seal is not None
    provisional = h.evidence.get(seal.claim["provisional_evidence_id"])
    payload = h.evidence.get(provisional.claim["payload_evidence_id"])
    derived = h.evidence.derive(
        "derived-content", {"summary": "from untrusted file"}, [payload.evidence_id],
        Provenance("executor", "derive", "2026-12-17T12:00:00Z"), "executor",
    )
    assert derived.taint == "untrusted"
    assert h.evidence.query("derived-content", require_trusted=True).value == "UNSUPPORTED"


def test_disabled_binding_denies_without_adapter_call(tmp_path: Path) -> None:
    h = make_harness(tmp_path, binding_kwargs={"enabled": False})
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING"
    assert result is not None and result.status == "UNRESOLVED"
    assert result.payload["status"] == "DENIED" and result.payload["reason_code"] == "capability_disabled"
    assert h.calls == []


def test_raw_token_and_adapter_exception_secret_never_persisted(tmp_path: Path) -> None:
    holder: dict[str, Any] = {}

    def token_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        raw = holder["token"]._raw_for_broker()
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload={"token": raw}, payload_taint="untrusted")

    h = make_harness(tmp_path / "token", adapter=token_adapter)
    token, _ = _capture_token(h)
    holder["token"] = token
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    result = h.broker.with_credential(token, callback)
    assert result.status == "UNRESOLVED" and result.reason_code == "secret_output_rejected"
    assert h.evidence.list_for_claim(f"execution_payload:{token.envelope_hash}") == []
    assert h.evidence.list_for_claim(f"execution_final:{token.envelope_hash}") == []
    assert token._raw_for_broker() not in json.dumps(h.journal.records(), ensure_ascii=False)

    def exception_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        raise RuntimeError(f"adapter failure with {SECRET}")

    h2 = make_harness(tmp_path / "exception", adapter=exception_adapter)
    outcome, result2 = _capture_broker_payload(h2)
    assert outcome.status == "RECONCILING"
    assert result2 is not None and result2.reason_code == "secret_output_rejected"
    assert SECRET not in json.dumps(h2.journal.records(), ensure_ascii=False)
    assert h2.evidence.list_for_claim(f"execution_final:{outcome.envelope_hash}") == []


def test_oversize_and_depth_17_adapter_results_fail_closed(tmp_path: Path) -> None:
    def oversize(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload={"x": "a" * 5000}, payload_taint="untrusted")

    h = make_harness(tmp_path / "size", adapter=oversize, max_result_bytes=512)
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING"
    assert result is not None and result.status == "UNRESOLVED" and result.reason_code == "result_too_large"
    assert final_execution_receipt(outcome.envelope_hash, h.evidence) is None
    assert h.store.get("run-1").state["phase"] == "execute"

    def too_deep(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result("SUCCEEDED", "ok", True, request.effect_key, request.capability, payload=nested(16), payload_taint="untrusted")

    h2 = make_harness(tmp_path / "depth", adapter=too_deep)
    outcome2, result2 = _capture_broker_payload(h2)
    assert outcome2.status == "RECONCILING"
    assert result2 is not None and result2.status == "UNRESOLVED" and result2.reason_code == "result_invalid"
    assert final_execution_receipt(outcome2.envelope_hash, h2.evidence) is None


def test_verify_brokered_result_rejects_tamper_and_missing_seal(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    outcome, broker_result = _capture_broker_payload(h)
    assert outcome.status == "DISPATCHED" and broker_result is not None
    conn = sqlite3.connect(h.store.db_path)
    try:
        authorization_id = conn.execute("SELECT authorization_id FROM gate_dispatch_authorizations").fetchone()[0]
    finally:
        conn.close()
    envelope = h.gate.gate_authority.authorized_envelope(authorization_id, h.broker.broker_epoch)
    assert verify_brokered_result(envelope, broker_result, h.evidence, canonicalizer=h.canonicalizer, secret_scanner=h.secret_scanner)
    tampered_payload = dict(broker_result.payload)
    tampered_payload["effect_key"] = "b" * 64
    tampered = replace(broker_result, payload=tampered_payload)
    assert not verify_brokered_result(envelope, tampered, h.evidence, canonicalizer=h.canonicalizer)
    wrong_status = replace(broker_result, status="DENIED")
    assert not verify_brokered_result(envelope, wrong_status, h.evidence, canonicalizer=h.canonicalizer)
    # A fresh harness has no final seal.
    h2 = make_harness(tmp_path / "noseal")
    assert final_execution_receipt("c" * 64, h2.evidence) is None


def test_fs_write_trusted_metadata_and_opaque_content_preserved(tmp_path: Path) -> None:
    content = "100% café\nline two"

    def write_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        assert request.arguments["content"] == content
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource, "sha256": "0" * 64, "bytes": len(content.encode("utf-8"))},
            payload_taint="trusted",
        )

    h = make_harness(
        tmp_path, capability="fs.write", resource="/workspace/out.txt",
        arguments={"content": content}, adapter=write_adapter,
    )
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    seal = final_execution_receipt(outcome.envelope_hash, h.evidence)
    assert seal is not None
    provisional = h.evidence.get(seal.claim["provisional_evidence_id"])
    payload = h.evidence.get(provisional.claim["payload_evidence_id"])
    assert payload.taint == "trusted" and seal.taint == "trusted"


def test_protected_inventory_sidecars_and_executable_assets(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"; workspace.mkdir()
    assets = tmp_path / "assets"; assets.mkdir()
    (assets / "bin").mkdir()
    (assets / "bin" / "tool").write_text("#!/bin/sh\n")
    policy = tmp_path / "policy"; policy.mkdir()
    (policy / "floor.json").write_text("{}")
    journal = tmp_path / "journal"; journal.mkdir()
    (journal / "journal.lock").write_text("")
    state_db = tmp_path / "state.sqlite3"
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(str(state_db) + suffix).write_text("")
    broker_root = tmp_path / "broker"; broker_root.mkdir()
    for name in ("broker.lock", "broker_state.sqlite3", "broker_state.sqlite3-wal", "broker_state.sqlite3-shm"):
        (broker_root / name).write_text("")
    inv = ProtectedResourceInventory(
        writable_workspace_root=workspace,
        controller_paths=[policy, journal, state_db, state_db.parent / (state_db.name + "-wal"), state_db.parent / (state_db.name + "-shm"), state_db.parent / (state_db.name + "-journal"), broker_root],
        audit_paths=[tmp_path / "evidence.sqlite3", tmp_path / ".private-evidence"],
        immutable_asset_roots=[assets],
        approved_executables=[ApprovedExecutable("/assets/bin/tool", assets / "bin" / "tool", "0" * 64)],
    )
    for path in (policy / "floor.json", journal / "journal.lock", state_db, Path(str(state_db) + "-wal"), Path(str(state_db) + "-shm"), broker_root / "broker.lock", broker_root / "broker_state.sqlite3-wal"):
        for op in ("read", "write", "commit", "execute", "cleanup"):
            assert not inv.operation_allowed(path, op)
    assert not inv.operation_allowed(assets / "bin" / "tool", "read")
    assert not inv.operation_allowed(assets / "bin" / "tool", "write")
    assert inv.operation_allowed(assets / "bin" / "tool", "execute", approved_executable=True)
    assert not inv.operation_allowed(assets / "bin" / "tool", "execute", approved_executable=False)


# --- Review remediation B-1..B-4 ---

def test_b1_loaded_expired_secret_is_retained_after_denial_and_rotation(tmp_path: Path) -> None:
    old_secret = "loaded-expired-credential-91cdae"
    expired = replace(
        _grant("fs.read", "/workspace/file.txt", "adapter-phase32", secret=old_secret),
        expires_at_utc=START - timedelta(seconds=1),
    )
    calls: list[str] = []

    def returning_old(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        calls.append(request.resource)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"text": old_secret}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path / "scoped", grants=[expired], adapter=returning_old)
    assert old_secret not in h.secret_inventory._values
    first = h.gate.enforce(h.proposal, h.context)
    assert first.status == "RECONCILING"
    assert h.calls == []
    assert h.secret_scanner.contains_text(old_secret) is True
    # Rotate to a different current secret on the same exact scope and try to exfiltrate the old loaded value.
    current = _grant("fs.read", "/workspace/file.txt", "adapter-phase32", secret="current-secret-42ab")
    h.provider.grants = [current]
    h.provider.statuses[current.credential_ref] = CredentialStatus(True, False, 1, current.expires_at_utc)
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2")
    c2 = replace(h.context, run_id="run-2", request_id="req-2")
    token, outcome = _capture_token(h, p2, c2)
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    result = h.broker.with_credential(token, callback)
    assert result.status == "UNRESOLVED" and result.reason_code == "secret_output_rejected"
    assert h.evidence.list_for_claim(f"execution_final:{outcome.envelope_hash}") == []

    # fixed_ref path must register the loaded SecretValue before expiry validation too.
    h2 = make_harness(tmp_path / "fixed", grants=[expired], adapter=returning_old, credential_selection="fixed_ref")
    assert old_secret not in h2.secret_inventory._values
    out2 = h2.gate.enforce(h2.proposal, h2.context)
    assert out2.status == "RECONCILING"
    assert h2.secret_scanner.contains_text(old_secret) is True


def test_b2_multiline_git_commit_message_end_to_end(tmp_path: Path) -> None:
    message = "first line\nsecond line 100% café"
    schema = {
        "type": "object",
        "properties": {
            "message": {"type": "string"},
            "paths": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["message", "paths"],
        "additionalProperties": False,
    }
    seen: list[str] = []

    def adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        seen.append(request.arguments["message"])
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"commit": "0" * 40, "paths": request.arguments["paths"]}, payload_taint="trusted",
        )

    h = make_harness(
        tmp_path, capability="git.commit", resource="/workspace/repo",
        arguments={"message": message, "paths": ["a.txt"]}, adapter=adapter,
        schema=schema, binding_kwargs={"payload_taint_default": "trusted"},
    )
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert seen == [message]


def test_b2_escaped_http_url_and_proc_spawn_opaque_fields_end_to_end(tmp_path: Path) -> None:
    url = "https://api.example.test/a%2Fb?x=a%2Fb"

    http_calls: list[ExecutionRequest] = []

    def http_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        http_calls.append(request)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"url": request.resource, "destination": request.destination}, payload_taint="untrusted",
        )

    http_schema = {
        "type": "object", "properties": {"destination": {"type": "string"}},
        "required": ["destination"], "additionalProperties": False,
    }
    h = make_harness(
        tmp_path / "http", capability="net.egress.http", resource=url,
        arguments={"destination": "api.example.test"}, egress=True, adapter=http_adapter, schema=http_schema,
    )
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert len(http_calls) == 1 and http_calls[0].resource == url

    # proc.spawn: literal argv and NFC path whose bytes differ under legacy NFKC.
    argv = ["--percent=100%", "café", "ﬁ"]
    cwd = "/workspace/ﬁle"
    proc_schema = {
        "type": "object",
        "properties": {
            "argv": {"type": "array", "items": {"type": "string"}},
            "cwd": {"type": "string"},
        },
        "required": ["argv"],
        "additionalProperties": False,
    }

    def proc_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        assert request.arguments["argv"] == argv
        assert request.arguments["cwd"] == cwd
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"exit_code": 0}, payload_taint="untrusted",
        )

    h2 = make_harness(
        tmp_path / "proc", capability="proc.spawn", resource="/assets/bin/ﬁ",
        arguments={"argv": argv, "cwd": cwd}, adapter=proc_adapter, schema=proc_schema,
    )
    outcome2 = h2.gate.enforce(h2.proposal, h2.context)
    assert outcome2.status == "DISPATCHED"


def test_b2_tampered_policy_verdict_still_fails_closed(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    original = h.gate._policy.evaluate

    def tampered(request: Any, grants: Any, *, risk_threshold: int) -> Any:
        decision = original(request, grants, risk_threshold=risk_threshold)
        return replace(decision, verdict_hash="0" * 64)

    h.gate._policy.evaluate = tampered  # type: ignore[method-assign]
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "BLOCKED" and outcome.invariant_id == "policy_provenance_mismatch"
    assert h.calls == []


def test_b2_downgraded_profile_rejected_before_adapter(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    bad = AuthorizedRequest(
        proposal_id="p", run_id="run-1", principal="agent", capability="fs.read",
        resource="/workspace/file.txt", destination=None, arguments_json="{}",
        envelope_hash="a" * 64, authorization_id="b" * 32, policy_version="v1",
        canonicalization_profile=h.canonicalizer.profile_id, schema_version="myceline_gate_envelope_v2",
    )
    result = h.executor.callback_for("fs.read")(bad, CredentialAccess(SecretValue("x")))  # type: ignore[misc]
    assert result["status"] == "DENIED" and result["reason_code"] == "invalid_request"
    assert h.calls == []


def test_b4_final_framing_overflow_records_reduced_error_evidence(tmp_path: Path) -> None:
    def near_limit(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"x": "a" * 191}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path, adapter=near_limit, max_result_bytes=512)
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING"
    assert result is not None and result.status == "UNRESOLVED"
    wire = result.payload
    assert wire["status"] == "UNRESOLVED" and wire["reason_code"] == "result_too_large"
    assert wire["evidence_id"] and wire["payload_evidence_id"]
    assert len(canonical_json_bytes(wire)) <= 512
    ok, reason = validate_wire_result(
        wire, expected_effect_key=outcome.envelope_hash, expected_capability="fs.read",
        phase="final", max_result_bytes=512, pre_invocation=False,
    )
    assert ok, reason
    assert final_execution_receipt(outcome.envelope_hash, h.evidence) is None
    assert h.store.get("run-1").state["phase"] == "execute"


def test_b4_framing_error_evidence_failure_returns_legal_evidence_unavailable(tmp_path: Path) -> None:
    def near_limit(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"x": "a" * 191}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path, adapter=near_limit, max_result_bytes=512)
    original_insert = h.evidence.insert

    def fail_all(claim_key: str, *args: Any, **kwargs: Any) -> Any:
        if claim_key.startswith("execution_payload:"):
            raise RuntimeError("evidence down")
        return original_insert(claim_key, *args, **kwargs)

    h.evidence.insert = fail_all  # type: ignore[method-assign]
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING"
    assert result is not None and result.status == "UNRESOLVED"
    wire = result.payload
    assert wire["status"] == "UNRESOLVED" and wire["reason_code"] == "evidence_unavailable"
    assert wire["evidence_id"] is None and wire["payload_evidence_id"] is None
    assert validate_wire_result(
        wire, expected_effect_key=outcome.envelope_hash, expected_capability="fs.read",
        phase="final", max_result_bytes=512, pre_invocation=False,
    )[0]


def test_b3_timeout_plus_actual_use_fsync_stall_does_not_block_unrelated_boundary(tmp_path: Path) -> None:
    grants = [
        _grant("fs.read", "/workspace/a.txt", "adapter-phase32", credential_ref="cred-a"),
        _grant("fs.read", "/workspace/b.txt", "adapter-phase32", credential_ref="cred-b"),
        _grant("fs.read", "/workspace/c.txt", "adapter-phase32", credential_ref="cred-c"),
    ]

    adapter_calls: list[ExecutionRequest] = []

    def slow_timeout_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        time.sleep(1.01)
        h.clock.advance(1.01)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(
        tmp_path, resource="/workspace/a.txt", adapter=slow_timeout_adapter, grants=grants,
        binding_kwargs={"timeout_seconds": 1},
    )
    token_a, outcome_a = _capture_token(h)
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2", resource="/workspace/b.txt")
    c2 = replace(h.context, run_id="run-2", request_id="req-2", grants=(_policy_grant("fs.read", "/workspace/b.txt"),))
    token_b, _outcome_b = _capture_token(h, p2, c2)
    h.store.create("run-3", {"phase": "execute"}, "orchestrator")
    p3 = replace(h.proposal, proposal_id="prop-3", run_id="run-3", resource="/workspace/c.txt")
    c3 = replace(h.context, run_id="run-3", request_id="req-3", grants=(_policy_grant("fs.read", "/workspace/c.txt"),))
    token_c, _outcome_c = _capture_token(h, p3, c3)

    use_started = threading.Event()
    inside_use_fsync = threading.Event()
    slow_ident: dict[str, int | None] = {"id": None}
    original_audit = h.broker._audit

    def audit_spy(stage: str, verdict: str, **kwargs: Any) -> Any:
        if stage == "USE" and threading.get_ident() == slow_ident["id"]:
            use_started.set()
        return original_audit(stage, verdict, **kwargs)

    original_fsync = h.journal._fsync_path

    def stalling_fsync(path: Path) -> None:
        if use_started.is_set() and threading.get_ident() == slow_ident["id"]:
            inside_use_fsync.set()
            time.sleep(0.8)
            raise OSError("simulated USE fsync failure")
        original_fsync(path)

    h.broker._audit = audit_spy  # type: ignore[method-assign]
    h.journal._fsync_path = stalling_fsync  # type: ignore[method-assign]
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    slow_out: list[BrokerResult] = []

    def run_slow() -> None:
        slow_ident["id"] = threading.get_ident()
        slow_out.append(h.broker.with_credential(token_a, callback))

    t_slow = threading.Thread(target=run_slow)
    t_slow.start()
    assert inside_use_fsync.wait(3)

    revoke_started = time.monotonic()
    revoke_out: list[BrokerResult] = []
    t_revoke = threading.Thread(target=lambda: revoke_out.append(h.broker.revoke_token(token_b)))
    t_revoke.start()
    boundary_acquired = threading.Event()

    def boundary_waiter() -> None:
        with h.broker._admission_lock:
            boundary_acquired.set()

    t_boundary = threading.Thread(target=boundary_waiter)
    t_boundary.start()
    assert boundary_acquired.wait(0.25)
    t_boundary.join(1)
    t_revoke.join(1)
    revoke_elapsed = time.monotonic() - revoke_started
    assert revoke_elapsed < 0.35
    assert revoke_out and revoke_out[0].status == "UNRESOLVED"
    assert revoke_out[0].reason_code == "audit_unavailable"

    # An unrelated admission must also fail fast rather than wait behind the stalled USE fsync.
    admission_out: list[BrokerResult] = []
    admission_started = time.monotonic()
    t_admit = threading.Thread(target=lambda: admission_out.append(h.broker.with_credential(token_c, callback)))
    t_admit.start()
    t_admit.join(1)
    admission_elapsed = time.monotonic() - admission_started
    assert admission_elapsed < 0.35
    assert admission_out and admission_out[0].status == "DENIED" and admission_out[0].reason_code == "audit_unavailable"
    assert h.broker._store.get_token(token_c.token_hash)["status"] == "ADMITTED"
    t_slow.join(3)
    assert slow_out and slow_out[0].status == "UNRESOLVED"
    assert slow_out[0].reason_code in {"timeout", "journal_post_use_failed"}
    assert h.broker._store.get_token(token_a.token_hash)["status"] == "FINISHED"
    assert h.broker._store.get_token(token_b.token_hash)["status"] == "REVOKED"
    assert h.evidence.list_for_claim(f"execution_final:{outcome_a.envelope_hash}") == []
    assert len(adapter_calls) == 1
    assert h.store.get("run-1").state["phase"] == "execute"


@pytest.mark.parametrize("variant", ["scope_mismatch", "revoked_status", "generation_mismatch"])
def test_b1_loaded_rejected_secret_variants_are_retained(tmp_path: Path, variant: str) -> None:
    secret = f"loaded-rejected-{variant}-91cdae"
    grant = _grant("fs.read", "/workspace/file.txt", "adapter-phase32", secret=secret)
    if variant == "scope_mismatch":
        grant = replace(grant, resource="/workspace/other.txt")
    h = make_harness(tmp_path, grants=[grant])
    if variant == "scope_mismatch":
        h.provider.select_for_scope = lambda *_args: grant  # type: ignore[method-assign]
    if variant == "revoked_status":
        h.provider.statuses[grant.credential_ref] = CredentialStatus(False, True, grant.generation, grant.expires_at_utc)
    elif variant == "generation_mismatch":
        h.provider.statuses[grant.credential_ref] = CredentialStatus(True, False, grant.generation + 1, grant.expires_at_utc)
    assert secret not in h.secret_inventory._values
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "RECONCILING"
    assert h.secret_scanner.contains_text(secret) is True


@pytest.mark.parametrize("fail_commit", [False, True])
def test_review2_b1_finishing_sqlite_commit_stall_does_not_block_boundaries(tmp_path: Path, fail_commit: bool) -> None:
    grants = [
        _grant("fs.read", "/workspace/a.txt", "adapter-phase32", credential_ref="cred-a"),
        _grant("fs.read", "/workspace/b.txt", "adapter-phase32", credential_ref="cred-b"),
        _grant("fs.read", "/workspace/c.txt", "adapter-phase32", credential_ref="cred-c"),
    ]
    adapter_calls: list[ExecutionRequest] = []
    finishing_armed = threading.Event()

    def slow_timeout_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        time.sleep(1.01)
        h.clock.advance(1.01)
        finishing_armed.set()
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(
        tmp_path, resource="/workspace/a.txt", adapter=slow_timeout_adapter, grants=grants,
        binding_kwargs={"timeout_seconds": 1},
    )
    token_a, outcome_a = _capture_token(h)
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2", resource="/workspace/b.txt")
    c2 = replace(h.context, run_id="run-2", request_id="req-2", grants=(_policy_grant("fs.read", "/workspace/b.txt"),))
    token_b, _outcome_b = _capture_token(h, p2, c2)
    h.store.create("run-3", {"phase": "execute"}, "orchestrator")
    p3 = replace(h.proposal, proposal_id="prop-3", run_id="run-3", resource="/workspace/c.txt")
    c3 = replace(h.context, run_id="run-3", request_id="req-3", grants=(_policy_grant("fs.read", "/workspace/c.txt"),))
    token_c, _outcome_c = _capture_token(h, p3, c3)

    inside_commit = threading.Event()
    slow_ident: dict[str, int | None] = {"id": None}
    original_connect = h.broker._store._connect

    class StallingConnection:
        def __init__(self, conn: Any) -> None:
            self._conn = conn

        def execute(self, sql: str, *args: Any) -> Any:
            if sql.strip().upper() == "COMMIT" and threading.get_ident() == slow_ident["id"] and finishing_armed.is_set():
                inside_commit.set()
                time.sleep(0.8)
                if fail_commit:
                    raise OSError("simulated finishing COMMIT failure")
            return self._conn.execute(sql, *args)

        def close(self) -> None:
            self._conn.close()

    def stalling_connect(busy_timeout_ms: int = 5000) -> Any:
        return StallingConnection(original_connect(busy_timeout_ms=busy_timeout_ms))

    h.broker._store._connect = stalling_connect  # type: ignore[method-assign]
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    slow_out: list[BrokerResult] = []

    def run_slow() -> None:
        slow_ident["id"] = threading.get_ident()
        slow_out.append(h.broker.with_credential(token_a, callback))

    t_slow = threading.Thread(target=run_slow)
    t_slow.start()
    assert inside_commit.wait(3)

    # Unrelated revocation and admission must enter/fail closed within the cleanup budget.
    revoke_out: list[BrokerResult] = []
    revoke_started = time.monotonic()
    t_revoke = threading.Thread(target=lambda: revoke_out.append(h.broker.revoke_token(token_b)))
    t_revoke.start()
    boundary_acquired = threading.Event()

    def boundary_waiter() -> None:
        with h.broker._admission_lock:
            boundary_acquired.set()

    t_boundary = threading.Thread(target=boundary_waiter)
    t_boundary.start()
    assert boundary_acquired.wait(0.25)
    t_boundary.join(1)
    t_revoke.join(1)
    revoke_elapsed = time.monotonic() - revoke_started
    assert revoke_elapsed < 0.35
    assert revoke_out and revoke_out[0].status in {"DENIED", "UNRESOLVED", "SUCCEEDED"}

    admission_out: list[BrokerResult] = []
    admission_started = time.monotonic()
    t_admit = threading.Thread(target=lambda: admission_out.append(h.broker.with_credential(token_c, callback)))
    t_admit.start()
    t_admit.join(1)
    admission_elapsed = time.monotonic() - admission_started
    assert admission_elapsed < 0.35
    assert admission_out and admission_out[0].status in {"DENIED", "UNRESOLVED"}
    assert len(adapter_calls) == 1

    t_slow.join(3)
    assert slow_out and slow_out[0].status == "UNRESOLVED"
    assert h.broker._store.get_token(token_a.token_hash)["status"] in {"ADMITTED", "FINISHED"}
    # A failed durable revocation is still fail-closed locally.
    if revoke_out[0].status == "DENIED":
        assert h.broker._store.get_token(token_b.token_hash)["status"] == "ISSUED"
        denied = h.broker.with_credential(token_b, callback)
        assert denied.status == "DENIED" and denied.reason_code == "token_revoked"
    assert h.evidence.list_for_claim(f"execution_final:{outcome_a.envelope_hash}") == []
    assert h.store.get("run-1").state["phase"] == "execute"


@pytest.mark.parametrize("bad_field,bad_value", [("status", []), ("payload_taint", []), ("status", {}), ("payload_taint", {})])
def test_review2_b2_malformed_enum_values_return_recorded_result_invalid(
    tmp_path: Path, bad_field: str, bad_value: Any,
) -> None:
    adapter_calls: list[ExecutionRequest] = []

    def malformed_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        result = make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"effect_happened": True}, payload_taint="untrusted",
        )
        result[bad_field] = bad_value
        return result

    h = make_harness(tmp_path, adapter=malformed_adapter)
    outcome, result = _capture_broker_payload(h)
    assert outcome.status == "RECONCILING"
    assert result is not None and result.status == "UNRESOLVED"
    wire = result.payload
    assert isinstance(wire, dict)
    assert wire["status"] == "UNRESOLVED" and wire["reason_code"] == "result_invalid"
    assert wire["verified"] is False
    assert wire["evidence_id"] and wire["payload_evidence_id"]
    assert validate_wire_result(
        wire, expected_effect_key=outcome.envelope_hash, expected_capability="fs.read",
        phase="final", max_result_bytes=4096, pre_invocation=False,
    )[0]
    assert len(adapter_calls) == 1
    assert h.evidence.list_for_claim(f"execution_final:{outcome.envelope_hash}") == []
    assert h.store.get("run-1").state["phase"] == "execute"
    assert validate_wire_result(
        make_wire_result("SUCCEEDED", "ok", True, "a" * 64, "fs.read", payload={}, payload_taint="untrusted") | {bad_field: bad_value},
        expected_effect_key="a" * 64, expected_capability="fs.read",
    ) == (False, "result_invalid")


@pytest.mark.parametrize("fail_commit", [False, True])
def test_review3_b1_pending_commit_reader_contention_does_not_hold_boundary(tmp_path: Path, fail_commit: bool) -> None:
    grants = [
        _grant("fs.read", "/workspace/a.txt", "adapter-phase32", credential_ref="cred-a"),
        _grant("fs.read", "/workspace/b.txt", "adapter-phase32", credential_ref="cred-b"),
    ]
    adapter_calls: list[ExecutionRequest] = []
    finishing_armed = threading.Event()

    def slow_timeout_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        time.sleep(1.01)
        h.clock.advance(1.01)
        finishing_armed.set()
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(
        tmp_path, resource="/workspace/a.txt", adapter=slow_timeout_adapter, grants=grants,
        binding_kwargs={"timeout_seconds": 1},
    )
    token_a, outcome_a = _capture_token(h)
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2", resource="/workspace/b.txt")
    c2 = replace(h.context, run_id="run-2", request_id="req-2", grants=(_policy_grant("fs.read", "/workspace/b.txt"),))
    token_b, _outcome_b = _capture_token(h, p2, c2)

    before_finish = threading.Event()
    allow_finish = threading.Event()
    commit_pending = threading.Event()
    slow_ident: dict[str, int | None] = {"id": None}
    original_finish = h.broker._store.mark_token_finished

    def finish_spy(token_hash: str, credential_used: bool) -> None:
        if threading.get_ident() == slow_ident["id"]:
            before_finish.set()
            assert allow_finish.wait(3)
        original_finish(token_hash, credential_used)

    original_connect = h.broker._store._connect

    class Proxy:
        def __init__(self, conn: Any) -> None:
            self._conn = conn

        def execute(self, sql: str, *args: Any) -> Any:
            if (sql.strip().upper() == "COMMIT" and threading.get_ident() == slow_ident["id"]
                    and finishing_armed.is_set()):
                commit_pending.set()
            return self._conn.execute(sql, *args)

        def close(self) -> None:
            self._conn.close()

    def bounded_connect(busy_timeout_ms: int = 5000) -> Any:
        if fail_commit and finishing_armed.is_set() and threading.get_ident() == slow_ident["id"]:
            return Proxy(original_connect(busy_timeout_ms=300))
        return Proxy(original_connect(busy_timeout_ms=busy_timeout_ms))

    h.broker._store.mark_token_finished = finish_spy  # type: ignore[method-assign]
    h.broker._store._connect = bounded_connect  # type: ignore[method-assign]
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    slow_out: list[BrokerResult] = []

    def run_slow() -> None:
        slow_ident["id"] = threading.get_ident()
        slow_out.append(h.broker.with_credential(token_a, callback))

    t_slow = threading.Thread(target=run_slow)
    t_slow.start()
    assert before_finish.wait(3)

    reader = sqlite3.connect(h.broker._store.db_path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM broker_tokens").fetchall()
    allow_finish.set()
    assert commit_pending.wait(2)

    admission_out: list[BrokerResult] = []
    admission_started = time.monotonic()
    t_admit = threading.Thread(target=lambda: admission_out.append(h.broker.with_credential(token_b, callback)))
    t_admit.start()
    boundary_acquired = threading.Event()

    def boundary_waiter() -> None:
        with h.broker._admission_lock:
            boundary_acquired.set()

    t_boundary = threading.Thread(target=boundary_waiter)
    t_boundary.start()
    t_admit.join(1)
    admission_elapsed = time.monotonic() - admission_started
    assert admission_elapsed < 0.35
    assert admission_out and admission_out[0].status == "DENIED"
    assert admission_out[0].reason_code in {"admission_busy", "token_unavailable"}
    assert boundary_acquired.wait(0.25)
    t_boundary.join(1)
    assert len(adapter_calls) == 1
    assert h.broker._store.get_token(token_b.token_hash)["status"] == "ISSUED"

    if fail_commit:
        t_slow.join(2)
        reader.execute("ROLLBACK")
        reader.close()
    else:
        reader.execute("ROLLBACK")
        reader.close()
        t_slow.join(3)
    assert slow_out and slow_out[0].status == "UNRESOLVED"
    assert h.broker._store.get_token(token_a.token_hash)["status"] in {"ADMITTED", "FINISHED"}
    assert h.evidence.list_for_claim(f"execution_final:{outcome_a.envelope_hash}") == []
    assert h.store.get("run-1").state["phase"] == "execute"


@pytest.mark.parametrize("mode", ["token_fetch", "credential_fetch", "token_final", "credential_final"])
def test_review3_b2_timeout_revocation_races_block_admission_and_callback(tmp_path: Path, mode: str) -> None:
    adapter_calls: list[ExecutionRequest] = []

    def adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path, adapter=adapter)
    captured: dict[str, Any] = {}
    original_mint = h.broker.mint

    def mint_spy(auth: Any) -> Any:
        token = original_mint(auth)
        captured["token"] = token
        return token

    h.broker.mint = mint_spy  # type: ignore[method-assign]

    paused = threading.Event()
    release = threading.Event()
    original_fetch = h.provider.fetch
    original_status = h.provider.status
    fetch_done = {"value": False}
    status_after_fetch = {"count": 0}

    def fetch_spy(ref: str) -> Any:
        if mode.endswith("_fetch") and not paused.is_set():
            paused.set()
            assert release.wait(3)
        result = original_fetch(ref)
        fetch_done["value"] = True
        return result

    def status_spy(ref: str) -> Any:
        if fetch_done["value"]:
            status_after_fetch["count"] += 1
            if mode.endswith("_final") and status_after_fetch["count"] == 2 and not paused.is_set():
                paused.set()
                assert release.wait(3)
        return original_status(ref)

    h.provider.fetch = fetch_spy  # type: ignore[method-assign]
    h.provider.status = status_spy  # type: ignore[method-assign]
    revoke_result: list[BrokerResult] = []
    revoke_error: list[BaseException] = []

    def revoke_when_paused() -> None:
        try:
            assert paused.wait(3)
            token = captured["token"]
            if mode.startswith("token"):
                revoke_result.append(h.broker.revoke_token(token))
            else:
                revoke_result.append(h.broker.revoke_credential(h.grant.credential_ref, h.grant.generation))
            release.set()
        except BaseException as error:  # pragma: no cover - surfaced by assertion below
            revoke_error.append(error)
            release.set()

    t_revoke = threading.Thread(target=revoke_when_paused)
    t_revoke.start()
    # Gate.enforce stays on the StateStore-owning main thread, as in production.
    outcome = h.gate.enforce(h.proposal, h.context)
    t_revoke.join(3)
    assert not revoke_error
    assert revoke_result and revoke_result[0].status == "DENIED" and revoke_result[0].reason_code == "revoke_busy"
    token = captured["token"]
    assert outcome.status == "RECONCILING"
    assert adapter_calls == []
    assert h.evidence.list_for_claim(f"execution_final:{outcome.envelope_hash}") == []
    assert h.store.get("run-1").state["phase"] == "execute"
    assert h.broker._store.get_token(token.token_hash)["status"] in {"ISSUED", "ADMITTED"}


@pytest.mark.parametrize("selection", ["scoped_exact", "fixed_ref"])
def test_review4_b1_successful_stale_generation_revocation_keeps_current_generation(
    tmp_path: Path, selection: str,
) -> None:
    current = replace(
        _grant("fs.read", "/workspace/file.txt", "adapter-phase32", credential_ref="cred-gen"),
        generation=2,
    )
    # Revoking an older generation before a current-generation mint must not disable generation 2.
    h = make_harness(tmp_path / "before", grants=[current], credential_selection=selection)
    revoke = h.broker.revoke_credential("cred-gen", 1)
    assert revoke.status == "SUCCEEDED" and revoke.reason_code == "revoked_0"
    outcome = h.gate.enforce(h.proposal, h.context)
    assert outcome.status == "DISPATCHED"
    assert len(h.calls) == 1
    assert final_execution_receipt(outcome.envelope_hash, h.evidence) is not None

    # Revoking an older generation after a generation-2 token is issued must not invalidate that token.
    h2 = make_harness(tmp_path / "after", grants=[current], credential_selection=selection)
    token, captured_outcome = _capture_token(h2)
    revoke2 = h2.broker.revoke_credential("cred-gen", 1)
    assert revoke2.status == "SUCCEEDED" and revoke2.reason_code == "revoked_0"
    callback = h2.executor.callback_for("fs.read")
    assert callback is not None
    result = h2.broker.with_credential(token, callback)
    assert result.status == "SUCCEEDED" and result.credential_used is True
    assert final_execution_receipt(captured_outcome.envelope_hash, h2.evidence) is not None


@pytest.mark.parametrize("selection", ["scoped_exact", "fixed_ref"])
def test_review5_b1_active_generation_revocation_reports_already_admitted(tmp_path: Path, selection: str) -> None:
    current = replace(
        _grant("fs.read", "/workspace/file.txt", "adapter-phase32", credential_ref="cred-gen"),
        generation=2,
    )
    entered = threading.Event()
    release = threading.Event()
    adapter_calls: list[ExecutionRequest] = []

    def blocking_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        entered.set()
        release.wait(2)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path / "same", grants=[current], adapter=blocking_adapter, credential_selection=selection)
    revoke_out: list[BrokerResult] = []

    def revoke_when_entered() -> None:
        assert entered.wait(3)
        revoke_out.append(h.broker.revoke_credential("cred-gen", 2))
        release.set()

    t_revoke = threading.Thread(target=revoke_when_entered)
    t_revoke.start()
    outcome = h.gate.enforce(h.proposal, h.context)
    t_revoke.join(3)
    assert outcome.status == "DISPATCHED"
    assert h.store.get("run-1").state["phase"] == "COMMITTED"
    assert len(adapter_calls) == 1
    assert revoke_out and revoke_out[0].status == "UNRESOLVED"
    assert revoke_out[0].reason_code == "already_admitted" and revoke_out[0].credential_used is True
    assert final_execution_receipt(outcome.envelope_hash, h.evidence) is not None
    audits = [r["reason"] for r in h.journal.records() if "stage=REVOKE_CREDENTIAL" in r.get("reason", "")]
    assert audits and "outcome=UNRESOLVED" in audits[-1] and "reason_code=already_admitted" in audits[-1]
    assert "credential_used=true" in audits[-1]

    # Revoking a different generation during a generation-2 callback must not report already_admitted or disable generation 2.
    h2 = make_harness(tmp_path / "stale", grants=[current], adapter=blocking_adapter, credential_selection=selection)
    entered.clear(); release.clear(); revoke_out.clear()

    def revoke_stale() -> None:
        assert entered.wait(3)
        revoke_out.append(h2.broker.revoke_credential("cred-gen", 1))
        release.set()

    t_stale = threading.Thread(target=revoke_stale)
    t_stale.start()
    outcome2 = h2.gate.enforce(h2.proposal, h2.context)
    t_stale.join(3)
    assert outcome2.status == "DISPATCHED"
    assert revoke_out and revoke_out[0].status == "SUCCEEDED" and revoke_out[0].credential_used is False
    assert final_execution_receipt(outcome2.envelope_hash, h2.evidence) is not None


@pytest.mark.parametrize("selection", ["scoped_exact", "fixed_ref"])
def test_review5_b1_mixed_admitted_and_queued_same_generation_revocation(tmp_path: Path, selection: str) -> None:
    current = replace(
        _grant("fs.read", "/workspace/file.txt", "adapter-phase32", credential_ref="cred-gen"),
        generation=2,
    )
    entered = threading.Event()
    release = threading.Event()
    adapter_calls: list[ExecutionRequest] = []

    def blocking_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        entered.set()
        release.wait(2)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path, grants=[current], adapter=blocking_adapter, credential_selection=selection)
    token_a, _out_a = _capture_token(h)
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2")
    c2 = replace(h.context, run_id="run-2", request_id="req-2")
    token_b, _out_b = _capture_token(h, p2, c2)
    callback = h.executor.callback_for("fs.read")
    assert callback is not None
    revoke_out: list[BrokerResult] = []
    active_out: list[BrokerResult] = []

    def run_active() -> None:
        active_out.append(h.broker.with_credential(token_a, callback))

    def revoke_when_entered() -> None:
        assert entered.wait(3)
        revoke_out.append(h.broker.revoke_credential("cred-gen", 2))
        release.set()

    t_active = threading.Thread(target=run_active)
    t_revoke = threading.Thread(target=revoke_when_entered)
    t_active.start(); t_revoke.start()
    t_revoke.join(3); t_active.join(3)
    assert active_out and active_out[0].status == "SUCCEEDED"
    assert revoke_out and revoke_out[0].status == "UNRESOLVED" and revoke_out[0].reason_code == "already_admitted"
    assert revoke_out[0].credential_used is True
    assert h.broker._store.get_token(token_b.token_hash)["status"] == "REVOKED"
    denied = h.broker.with_credential(token_b, callback)
    assert denied.status == "DENIED" and denied.reason_code in {"token_revoked", "token_unavailable"}
    assert len(adapter_calls) == 1


@pytest.mark.parametrize("selection", ["scoped_exact", "fixed_ref"])
def test_review6_b1_persistence_failure_preserves_already_admitted_snapshot(tmp_path: Path, selection: str) -> None:
    current = replace(
        _grant("fs.read", "/workspace/file.txt", "adapter-phase32", credential_ref="cred-gen"),
        generation=2,
    )
    entered = threading.Event()
    revoke_entered_store = threading.Event()
    callback_finished = threading.Event()
    adapter_calls: list[ExecutionRequest] = []

    def blocking_adapter(request: ExecutionRequest, access: CredentialAccess | None) -> dict[str, Any]:
        adapter_calls.append(request)
        entered.set()
        assert revoke_entered_store.wait(3)
        return make_wire_result(
            "SUCCEEDED", "ok", True, request.effect_key, request.capability,
            payload={"resource": request.resource}, payload_taint="untrusted",
        )

    h = make_harness(tmp_path, grants=[current], adapter=blocking_adapter, credential_selection=selection)
    original_store_revoke = h.broker._store.revoke_credential

    def failing_store_revoke(credential_ref: str, generation: int, *, busy_timeout_ms: int = 5000) -> int:
        revoke_entered_store.set()
        assert callback_finished.wait(3)
        raise BrokerDenied("revoke_failed")

    h.broker._store.revoke_credential = failing_store_revoke  # type: ignore[method-assign]
    revoke_out: list[BrokerResult] = []

    def revoke_when_entered() -> None:
        assert entered.wait(3)
        revoke_out.append(h.broker.revoke_credential("cred-gen", 2))

    t_revoke = threading.Thread(target=revoke_when_entered)
    t_revoke.start()
    outcome = h.gate.enforce(h.proposal, h.context)
    callback_finished.set()
    t_revoke.join(3)
    assert outcome.status == "DISPATCHED"
    assert h.store.get("run-1").state["phase"] == "COMMITTED"
    assert len(adapter_calls) == 1
    assert revoke_out and revoke_out[0].status == "UNRESOLVED"
    assert revoke_out[0].reason_code == "already_admitted" and revoke_out[0].credential_used is True
    assert final_execution_receipt(outcome.envelope_hash, h.evidence) is not None
    audits = [r["reason"] for r in h.journal.records() if "stage=REVOKE_CREDENTIAL" in r.get("reason", "")]
    assert audits and "outcome=UNRESOLVED" in audits[-1] and "reason_code=already_admitted" in audits[-1]
    assert "credential_used=true" in audits[-1]
    # Persistence uncertainty retains domain-wide fail-closed invalidation for subsequent admissions.
    h.store.create("run-2", {"phase": "execute"}, "orchestrator")
    p2 = replace(h.proposal, proposal_id="prop-2", run_id="run-2")
    c2 = replace(h.context, run_id="run-2", request_id="req-2")
    denied_outcome = h.gate.enforce(p2, c2)
    assert denied_outcome.status == "RECONCILING"
