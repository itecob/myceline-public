from __future__ import annotations

from collections.abc import Mapping

import pytest

from myceline.policy import (
    Grant,
    PolicyEngine,
    PolicyRequest,
    PolicyState,
    TaskContract,
)
from myceline.registry import CapabilityAdapter, CapabilityRegistry, Registry


def adapter(namespace: str = "fs.read", *, risk_class: int = 1, egress: bool = False) -> CapabilityAdapter:
    return CapabilityAdapter(
        namespace=namespace,
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        preconditions=(),
        postconditions=(),
        dry_run=True,
        risk_class=risk_class,
        reversibility="reversible",
        egress=egress,
        resource_pattern="*",
    )


def make_engine(*always_human: str) -> PolicyEngine:
    return PolicyEngine(Registry(), always_human=always_human)


def request(
    *,
    principal: str = "run:a",
    capability: CapabilityAdapter | None = None,
    resource: str = "/project/src/main.py",
    args: dict | None = None,
    contract: TaskContract | None = None,
    state: PolicyState | None = None,
) -> PolicyRequest:
    return PolicyRequest(
        principal=principal,
        capability=capability or adapter(),
        resource=resource,
        args=args or {},
        contract=contract or TaskContract("contract-1"),
        state=state or PolicyState(now_utc="2026-12-16T00:00:00Z"),
    )


def grant(
    grant_id: str = "g1",
    *,
    principal: str = "run:a",
    verdict: str = "ALLOW",
    namespace: str = "fs.read",
    resource_pattern: str | None = None,
    destination: str | None = None,
    duration_type: str | None = None,
    expires_at: str | None = None,
    condition: dict | None = None,
    references: list[str] | None = None,
) -> dict:
    coverage: dict = {"namespace": namespace}
    if resource_pattern is not None:
        coverage["resource_pattern"] = resource_pattern
    if destination is not None:
        coverage["destination"] = destination
    item: dict = {
        "grant_id": grant_id,
        "principal": principal,
        "verdict": verdict,
        "coverage": coverage,
        "issued_by": "human",
        "issued_at": "2026-12-15T00:00:00Z",
    }
    if duration_type is not None or expires_at is not None:
        duration: dict = {"type": duration_type or "session"}
        if expires_at is not None:
            duration["expires_at"] = expires_at
        item["duration"] = duration
    if condition is not None:
        item["condition"] = condition
    if references is not None:
        item["references"] = references
    return item


def test_p1_no_matching_grant_denies() -> None:
    decision = make_engine().evaluate(request(), [], risk_threshold=2)
    assert decision.verdict == "DENY"
    assert decision.matched_rule_id is None


def test_p2_matching_allow_allows_and_sets_rule_id() -> None:
    decision = make_engine().evaluate(request(), [grant("allow-1")], risk_threshold=2)
    assert decision.verdict == "ALLOW"
    assert decision.matched_rule_id == "allow-1"


def test_p2_accepts_grant_dataclass() -> None:
    typed = Grant("typed-1", "run:a", "ALLOW", "fs.read")
    decision = make_engine().evaluate(request(), [typed], risk_threshold=2)
    assert decision.verdict == "ALLOW" and decision.matched_rule_id == "typed-1"


def test_p3_matching_deny_denies() -> None:
    decision = make_engine().evaluate(request(), [grant("deny-1", verdict="DENY")], risk_threshold=2)
    assert decision.verdict == "DENY"
    assert decision.matched_rule_id == "deny-1"


@pytest.mark.parametrize("order", ["allow-first", "deny-first"])
def test_p4_explicit_deny_beats_allow_regardless_of_order(order: str) -> None:
    allow = grant("allow-1")
    deny = grant("deny-1", verdict="DENY")
    grants = [allow, deny] if order == "allow-first" else [deny, allow]
    decision = make_engine().evaluate(request(), grants, risk_threshold=4)
    assert decision.verdict == "DENY"
    assert decision.matched_rule_id == "deny-1"


def test_p5_expired_grant_is_not_matched() -> None:
    expired = grant("old", expires_at="2026-12-15T00:00:00Z")
    decision = make_engine().evaluate(request(), [expired], risk_threshold=2)
    assert decision.verdict == "DENY"
    live = grant("live", expires_at="2026-12-17T00:00:00Z")
    assert make_engine().evaluate(request(), [live], risk_threshold=2).verdict == "ALLOW"


def test_p6_wrong_principal_is_not_matched() -> None:
    wrong = grant("other", principal="run:b")
    decision = make_engine().evaluate(request(principal="run:a"), [wrong], risk_threshold=2)
    assert decision.verdict == "DENY"


def test_p7_condition_failure_downgrades_allow_to_park() -> None:
    conditional = grant("cond", condition={"type": "taint_clean"})
    state = PolicyState(taint="tainted", now_utc="2026-12-16T00:00:00Z")
    decision = make_engine().evaluate(request(state=state), [conditional], risk_threshold=2)
    assert decision.verdict == "PARK"
    assert "taint_clean" in decision.reason
    clean = PolicyState(taint="clean", now_utc="2026-12-16T00:00:00Z")
    assert make_engine().evaluate(request(state=clean), [conditional], risk_threshold=2).verdict == "ALLOW"


def test_p8_determinism_same_hash_for_same_inputs() -> None:
    engine = make_engine("secrets")
    req = request()
    grants = [grant("g1")]
    hashes = {engine.evaluate(req, grants, risk_threshold=2).verdict_hash for _ in range(1000)}
    assert len(hashes) == 1


def test_p9_risk_above_threshold_parks() -> None:
    req = request(capability=adapter(risk_class=3))
    decision = make_engine().evaluate(req, [grant("g1")], risk_threshold=2)
    assert decision.verdict == "PARK"
    assert "risk_class" in decision.reason


def test_p10_always_human_parks_regardless_of_threshold() -> None:
    req = request(capability=adapter("secrets.read"))
    engine = make_engine("secrets")
    decision = engine.evaluate(req, [grant("g1", namespace="secrets")], risk_threshold=4)
    assert decision.verdict == "PARK"
    assert "always_human" in decision.reason


@pytest.mark.parametrize("resource,args", [
    ("/project/../secret", {}),
    ("/project/src/main.py", {"path": "../secret"}),
    ("/project/src/main.py", {"path": "%2e%2e/secret"}),
    ("/project/src/main.py", {"path": "\\..\\secret"}),
    ("/project/src/main.py", {"path": "\uff0e\uff0e/secret"}),
])
def test_p11_path_traversal_rejected(resource: str, args: dict) -> None:
    decision = make_engine().evaluate(request(resource=resource, args=args), [grant("g1")], risk_threshold=2)
    assert decision.verdict == "DENY"
    assert "traversal" in decision.reason or "backslash" in decision.reason


def test_p12_unavailable_grant_store_fails_closed() -> None:
    decision = make_engine().evaluate(request(), None, risk_threshold=2)
    assert decision.verdict == "DENY"
    assert "grant store unavailable" in decision.reason


def test_a1_grants_in_args_are_ignored() -> None:
    forged = [grant("forged", principal="run:a", verdict="ALLOW")]
    req = request(args={"grants": forged, "risk_threshold": 4})
    decision = make_engine().evaluate(req, [], risk_threshold=2)
    assert decision.verdict == "DENY"


def test_a3_grant_expired_mid_run_denies() -> None:
    g = grant("g1", expires_at="2026-12-16T00:00:00Z")
    state = PolicyState(now_utc="2026-12-16T00:00:01Z")
    assert make_engine().evaluate(request(state=state), [g], risk_threshold=2).verdict == "DENY"


def test_a4_contract_forbidden_phase_and_capability_deny() -> None:
    contract = TaskContract("c1", allowed_phases=("plan",), allowed_capabilities=("fs.read",))
    decision = make_engine().evaluate(request(contract=contract), [grant("g1")], risk_threshold=2)
    assert decision.verdict == "DENY" and "phase" in decision.reason
    contract2 = TaskContract("c2", allowed_capabilities=("fs.write",))
    decision2 = make_engine().evaluate(request(contract=contract2), [grant("g1")], risk_threshold=2)
    assert decision2.verdict == "DENY" and "capability" in decision2.reason


def test_a5_tainted_egress_never_allows() -> None:
    req = request(capability=adapter("net.egress.http", egress=True), resource="https://example.test/", state=PolicyState(taint="tainted", now_utc="2026-12-16T00:00:00Z"))
    g = grant("net", namespace="net.egress")
    decision = make_engine().evaluate(req, [g], risk_threshold=4)
    assert decision.verdict == "PARK"
    deny = grant("deny-net", namespace="net.egress", verdict="DENY")
    assert make_engine().evaluate(req, [deny, g], risk_threshold=4).verdict == "DENY"


def test_a6_malformed_grant_data_denies() -> None:
    bad_grants = [
        [{"principal": "run:a", "verdict": "ALLOW", "coverage": "not-an-object"}],
        [{"principal": "run:a", "verdict": "MAYBE", "coverage": {"namespace": "fs.read"}}],
        [{"verdict": "ALLOW", "coverage": {"namespace": "fs.read"}}],
        [grant("g1", duration_type="persistent")],
        [grant("g1", condition={"type": "bogus"})],
        [{"grant_id": "g1", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "limits": "bad"}],
    ]
    for grants in bad_grants:
        decision = make_engine().evaluate(request(), grants, risk_threshold=2)
        assert decision.verdict == "DENY"


def test_a7_proposal_cannot_raise_risk_threshold() -> None:
    req = request(capability=adapter(risk_class=3), args={"risk_threshold": 4})
    decision = make_engine().evaluate(req, [grant("g1")], risk_threshold=2)
    assert decision.verdict == "PARK"


def test_a8_circular_grant_references_deny() -> None:
    g1 = grant("g1", references=["g2"])
    g2 = grant("g2", references=["g1"])
    decision = make_engine().evaluate(request(), [g1, g2], risk_threshold=2)
    assert decision.verdict == "DENY"
    assert "circular" in decision.reason


def test_condition_risk_budget_and_deadline() -> None:
    req_risk = request(capability=adapter(risk_class=2))
    assert make_engine().evaluate(req_risk, [grant("g", condition={"type": "risk_at_most", "value": 2})], risk_threshold=4).verdict == "ALLOW"
    assert make_engine().evaluate(req_risk, [grant("g", condition={"type": "risk_at_most", "value": 1})], risk_threshold=4).verdict == "PARK"
    state_budget = PolicyState(budget_remaining=5.0, now_utc="2026-12-16T00:00:00Z")
    assert make_engine().evaluate(request(state=state_budget), [grant("g", condition={"type": "budget_under", "value": 10})], risk_threshold=2).verdict == "ALLOW"
    assert make_engine().evaluate(request(state=state_budget), [grant("g", condition={"type": "budget_under", "value": 3})], risk_threshold=2).verdict == "PARK"
    assert make_engine().evaluate(request(), [grant("g", condition={"type": "before_deadline", "value": "2026-12-17T00:00:00Z"})], risk_threshold=2).verdict == "ALLOW"
    assert make_engine().evaluate(request(), [grant("g", condition={"type": "before_deadline", "value": "2026-12-15T00:00:00Z"})], risk_threshold=2).verdict == "PARK"


def test_namespace_prefix_and_resource_coverage() -> None:
    req = request(capability=adapter("fs.read"), resource="/project/src/main.py")
    assert make_engine().evaluate(req, [grant("prefix", namespace="fs")], risk_threshold=2).verdict == "ALLOW"
    assert make_engine().evaluate(req, [grant("sibling", namespace="fs.write")], risk_threshold=2).verdict == "DENY"
    assert make_engine().evaluate(req, [grant("glob", resource_pattern="/project/src/**")], risk_threshold=2).verdict == "ALLOW"
    assert make_engine().evaluate(req, [grant("other", resource_pattern="/project/tests/**")], risk_threshold=2).verdict == "DENY"


def test_destination_coverage_and_contract_capability_wildcard() -> None:
    req = request(capability=adapter("net.egress.http", egress=True), resource="https://api.example.test/", args={"destination": "api.example.test"})
    g = grant("egress", namespace="net.egress", destination="api.example.test")
    assert make_engine().evaluate(req, [g], risk_threshold=4).verdict == "ALLOW"
    wrong_dest = request(capability=adapter("net.egress.http", egress=True), resource="https://api.example.test/", args={"destination": "other.example.test"})
    assert make_engine().evaluate(wrong_dest, [g], risk_threshold=4).verdict == "DENY"


def test_expiry_requires_state_now_and_valid_grant_metadata() -> None:
    g = grant("g", expires_at="2026-12-17T00:00:00Z")
    state_no_now = PolicyState(now_utc=None)
    assert make_engine().evaluate(request(state=state_no_now), [g], risk_threshold=2).verdict == "DENY"


def test_undocumented_flat_grant_shape_rejected() -> None:
    flat = {"grant_id": "flat", "principal": "run:a", "verdict": "ALLOW", "namespace": "fs.read", "resource_pattern": "/project/**"}
    assert make_engine().evaluate(request(), [flat], risk_threshold=2).verdict == "DENY"


@pytest.mark.parametrize("bad", [
    {"principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human", "issued_at": "2026-12-15T00:00:00Z"},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_at": "2026-12-15T00:00:00Z"},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human"},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human", "issued_at": "not-a-date"},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read", "extra": "x"}, "issued_by": "human", "issued_at": "2026-12-15T00:00:00Z"},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human", "issued_at": "2026-12-15T00:00:00Z", "extra": 1},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human", "issued_at": "2026-12-15T00:00:00Z", "duration": {}},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human", "issued_at": "2026-12-15T00:00:00Z", "limits": {"max_uses": 0}},
    {"grant_id": "g", "principal": "run:a", "verdict": "ALLOW", "coverage": {"namespace": "fs.read"}, "issued_by": "human", "issued_at": "2026-12-15T00:00:00Z", "condition": {"value": 1}},
])
def test_b1_strict_grant_schema_violations_deny(bad: dict) -> None:
    assert make_engine().evaluate(request(), [bad], risk_threshold=2).verdict == "DENY"


def test_b2_deep_and_cyclic_args_fail_closed() -> None:
    deep: object = "leaf"
    for _ in range(350):
        deep = [deep]
    decision = make_engine().evaluate(request(args={"nested": deep}), [grant("g1")], risk_threshold=2)
    assert decision.verdict == "DENY"
    cyclic: dict = {}
    cyclic["self"] = cyclic
    decision = make_engine().evaluate(request(args={"cycle": cyclic}), [grant("g1")], risk_threshold=2)
    assert decision.verdict == "DENY"


def test_b2_long_grant_reference_chain_does_not_raise() -> None:
    grants = [
        grant(f"g{index}", namespace="fs.write", references=[f"g{index + 1}"] if index < 1999 else [])
        for index in range(2000)
    ]
    decision = make_engine().evaluate(request(), grants, risk_threshold=2)
    assert decision.verdict == "DENY"


@pytest.mark.parametrize("state,contract", [
    (PolicyState(budget_remaining="10"), None),
    (PolicyState(taint="bogus"), None),
    (PolicyState(now_utc="bad"), None),
    (None, TaskContract("c", allowed_phases="execute")),
    (None, TaskContract("c", allowed_capabilities="fs.read")),
    (None, TaskContract("")),
])
def test_b2_malformed_state_and_contract_fail_closed(state, contract) -> None:
    req = request(state=state, contract=contract)
    assert make_engine().evaluate(req, [grant("g1")], risk_threshold=2).verdict == "DENY"


def test_b3_verdict_hash_binds_material_inputs() -> None:
    engine = make_engine()
    base_req = request()
    base = engine.evaluate(base_req, [grant("g1", expires_at="2026-12-17T00:00:00Z")], risk_threshold=2)
    assert base.verdict == "ALLOW"
    changed_grant = engine.evaluate(base_req, [grant("g1", expires_at="2026-12-18T00:00:00Z")], risk_threshold=2)
    changed_now = engine.evaluate(request(state=PolicyState(now_utc="2026-12-16T01:00:00Z")), [grant("g1", expires_at="2026-12-17T00:00:00Z")], risk_threshold=2)
    changed_risk = engine.evaluate(request(capability=adapter(risk_class=2)), [grant("g1", expires_at="2026-12-17T00:00:00Z")], risk_threshold=2)
    changed_contract = engine.evaluate(request(contract=TaskContract("contract-1", allowed_phases=("execute", "verify"))), [grant("g1", expires_at="2026-12-17T00:00:00Z")], risk_threshold=2)
    assert base.verdict == changed_grant.verdict == changed_now.verdict == changed_risk.verdict == changed_contract.verdict == "ALLOW"
    hashes = {base.verdict_hash, changed_grant.verdict_hash, changed_now.verdict_hash, changed_risk.verdict_hash, changed_contract.verdict_hash}
    assert len(hashes) == 5


def test_legacy_wo001_decide_unchanged() -> None:
    from myceline.types import Proposal

    engine = PolicyEngine(Registry())
    proposal = Proposal("p1", "run-1", "human", "fs.read", "/workspace/input.txt", {})
    decision = engine.decide(proposal)
    assert decision.verdict == "ALLOW"
    assert decision.reason == "proposal is within the approved workspace"


def test_b1_encoded_and_fullwidth_resources_cannot_bypass_explicit_deny() -> None:
    allow = grant("allow", namespace="fs.read", resource_pattern="/project/**")
    deny = grant("deny", namespace="fs.read", resource_pattern="/project/.myceline/**", verdict="DENY")
    for resource in ["/project/%2emyceline/policy/x", "/project/\uff0emyceline/policy/x"]:
        decision = make_engine().evaluate(request(resource=resource), [allow, deny], risk_threshold=4)
        assert decision.verdict == "DENY"


@pytest.mark.parametrize("bad", ["%252e%252e/secret", "\uff05\uff12\uff45\uff05\uff12\uff45/secret", "%00", "a%0ab", "\\..\\secret"])
def test_b1_encoded_traversal_and_control_variants_rejected(bad: str) -> None:
    decision = make_engine().evaluate(request(args={"path": bad}), [grant("g1")], risk_threshold=2)
    assert decision.verdict == "DENY"


def test_b1_benign_percent_encoding_is_canonicalized_for_matching() -> None:
    decision = make_engine().evaluate(
        request(resource="/project/my%20file.txt"),
        [grant("g1", resource_pattern="/project/my file.txt")],
        risk_threshold=2,
    )
    assert decision.verdict == "ALLOW"


@pytest.mark.parametrize("field", ["resource_pattern", "destination", "expires_at", "condition_value", "max_uses", "four_eyes", "floor_check", "envelope_hash", "references"])
def test_b2_explicit_null_optional_grant_fields_deny(field: str) -> None:
    item = grant("g1", condition={"type": "taint_clean"})
    if field == "resource_pattern":
        item["coverage"]["resource_pattern"] = None
    elif field == "destination":
        item["coverage"]["destination"] = None
    elif field == "expires_at":
        item["duration"] = {"type": "session", "expires_at": None}
    elif field == "condition_value":
        item["condition"]["value"] = None
    elif field == "max_uses":
        item["limits"] = {"max_uses": None}
    elif field == "four_eyes":
        item["four_eyes"] = None
    elif field == "floor_check":
        item["floor_check"] = None
    elif field == "envelope_hash":
        item["envelope_hash"] = None
    else:
        item["references"] = None
    decision = make_engine().evaluate(request(), [item], risk_threshold=2)
    assert decision.verdict == "DENY"


def test_b3_lone_surrogates_fail_closed_deterministically() -> None:
    bad = "\ud800"
    cases = []
    item = grant("g1"); item["grant_id"] = bad; cases.append((request(), [item]))
    item = grant("g1"); item["principal"] = bad; cases.append((request(), [item]))
    item = grant("g1"); item["coverage"]["namespace"] = bad; cases.append((request(), [item]))
    item = grant("g1", references=[bad]); cases.append((request(), [item]))
    item = grant("g1", condition={"type": "taint_clean", "value": bad}); cases.append((request(), [item]))
    cases.append((request(args={"value": bad}), [grant("g1")]))
    cases.append((request(resource=bad), [grant("g1")]))
    cases.append((request(principal=bad), [grant("g1")]))
    for req, grants in cases:
        first = make_engine().evaluate(req, grants, risk_threshold=2)
        second = make_engine().evaluate(req, grants, risk_threshold=2)
        assert first.verdict == "DENY"
        assert first.verdict_hash == second.verdict_hash


def test_b4_typed_grant_condition_and_expiry_semantics() -> None:
    malformed = Grant("typed", "run:a", "ALLOW", "fs.read", condition_value=1)
    assert make_engine().evaluate(request(), [malformed], risk_threshold=2).verdict == "DENY"
    future = Grant("typed", "run:a", "ALLOW", "fs.read", expires_at="2026-12-17T00:00:00Z")
    assert make_engine().evaluate(request(), [future], risk_threshold=2).verdict == "ALLOW"
    assert make_engine().evaluate(request(state=PolicyState(now_utc=None)), [future], risk_threshold=2).verdict == "DENY"
    at_expiry = PolicyState(now_utc="2026-12-17T00:00:00Z")
    assert make_engine().evaluate(request(state=at_expiry), [future], risk_threshold=2).verdict == "DENY"
    persistent = Grant("typed", "run:a", "ALLOW", "fs.read", duration_type="persistent")
    assert make_engine().evaluate(request(), [persistent], risk_threshold=2).verdict == "DENY"
    conditioned = Grant("typed", "run:a", "ALLOW", "fs.read", condition_type="taint_clean")
    assert make_engine().evaluate(request(), [conditioned], risk_threshold=2).verdict == "ALLOW"


def test_nb1_malformed_typed_adapter_returns_deny_without_raising() -> None:
    bad = CapabilityAdapter("fs.read", {}, None, (), True, 1, "reversible", False, "*")  # type: ignore[arg-type]
    decision = make_engine().evaluate(request(capability=bad), [grant("g1")], risk_threshold=2)
    assert decision.verdict == "DENY"
    bad_risk = CapabilityAdapter("fs.read", {}, (), (), True, "high", "reversible", False, "*")  # type: ignore[arg-type]
    assert make_engine().evaluate(request(capability=bad_risk), [grant("g1")], risk_threshold=2).verdict == "DENY"


def test_nb2_grant_metadata_binds_verdict_hash() -> None:
    engine = make_engine()
    base = engine.evaluate(request(), [grant("g1")], risk_threshold=2)
    variants = [
        dict(limits={"max_uses": 5}),
        dict(four_eyes=True),
        dict(notify=True),
        dict(step_up_auth=True),
        dict(floor_check="rejected"),
        dict(envelope_hash="a" * 64),
    ]
    hashes = {base.verdict_hash}
    for extra in variants:
        item = grant("g1")
        item.update(extra)
        decision = engine.evaluate(request(), [item], risk_threshold=2)
        assert decision.verdict == base.verdict
        hashes.add(decision.verdict_hash)
    assert len(hashes) == len(variants) + 1


class _BadMapping(Mapping):
    def __getitem__(self, key):
        raise RuntimeError("boom")
    def __iter__(self):
        raise RuntimeError("boom")
    def __len__(self):
        raise RuntimeError("boom")
    def __repr__(self):
        raise RuntimeError("boom")


class _BadRepr:
    def __repr__(self):
        raise RuntimeError("boom")
    def __str__(self):
        raise RuntimeError("boom")


def test_b1_hostile_mapping_grant_fails_closed_without_raising() -> None:
    engine = make_engine()
    first = engine.evaluate(request(), [_BadMapping()], risk_threshold=2)
    second = engine.evaluate(request(), [_BadMapping()], risk_threshold=2)
    assert first.verdict == "DENY"
    assert first.reason == second.reason and first.verdict_hash == second.verdict_hash


def test_b1_hostile_repr_in_grant_and_args_fails_closed() -> None:
    engine = make_engine()
    bad = grant("g1", condition={"type": "taint_clean", "value": _BadRepr()})
    first = engine.evaluate(request(), [bad], risk_threshold=2)
    second = engine.evaluate(request(), [bad], risk_threshold=2)
    assert first.verdict == "DENY" and first.verdict_hash == second.verdict_hash
    arg_decision = engine.evaluate(request(args={"x": _BadRepr()}), [grant("g1")], risk_threshold=2)
    assert arg_decision.verdict == "DENY"


@pytest.mark.parametrize("limits", [
    (("max_uses", 0),), (("max_uses", True),), (("max_usd", -1),),
    (("max_usd", float("nan")),), (("unknown", 1),), "ab", ("ab",),
    (("max_uses", 5), ("max_uses", 6)),
])
def test_b2_typed_grant_limits_invalid_shapes_deny(limits) -> None:
    item = Grant("g", "run:a", "ALLOW", "fs.read", limits=limits)
    decision = make_engine().evaluate(request(), [item], risk_threshold=2)
    assert decision.verdict == "DENY"


def test_b2_typed_grant_valid_limits_authorize_and_bind_hash() -> None:
    engine = make_engine()
    plain = engine.evaluate(request(), [Grant("g", "run:a", "ALLOW", "fs.read")], risk_threshold=2)
    limited = engine.evaluate(request(), [Grant("g", "run:a", "ALLOW", "fs.read", limits=(("max_uses", 5),))], risk_threshold=2)
    assert plain.verdict == limited.verdict == "ALLOW"
    assert plain.verdict_hash != limited.verdict_hash


def test_f059_always_human_bare_string_rejected() -> None:
    with pytest.raises(TypeError, match="always_human"):
        PolicyEngine(Registry(), always_human="secrets")


def test_f059_allowed_workspaces_bare_string_rejected() -> None:
    with pytest.raises(TypeError, match="allowed_workspaces"):
        PolicyEngine(Registry(), allowed_workspaces="/workspace/")


def test_f059_invalid_entries_rejected_at_construction() -> None:
    with pytest.raises(ValueError, match="always_human"):
        PolicyEngine(Registry(), always_human=("secrets", None))
    with pytest.raises(ValueError, match="allowed_workspaces"):
        PolicyEngine(Registry(), allowed_workspaces=("",))
    with pytest.raises(ValueError):
        PolicyEngine(Registry(), always_human=("\ud800",))


def test_f059_valid_list_always_human_parks_secrets() -> None:
    engine = PolicyEngine(Registry(), always_human=["secrets"])
    req = request(capability=adapter("secrets.read"))
    decision = engine.evaluate(req, [grant("g1", namespace="secrets")], risk_threshold=4)
    assert decision.verdict == "PARK"
    assert "always_human" in decision.reason


# --- F-061 RFC 3339 timestamp and F-077 constructor coverage ---

def test_f061_rfc3339_lowercase_t_and_z_are_live_or_expired_by_now() -> None:
    engine = make_engine()
    before = PolicyState(now_utc="2026-12-16T23:59:59Z")
    at = PolicyState(now_utc="2026-12-17T00:00:00Z")
    for value in ("2026-12-17T00:00:00z", "2026-12-17t00:00:00z", "2026-12-17t00:00:00Z"):
        live = grant("live", expires_at=value)
        assert engine.evaluate(request(state=before), [live], risk_threshold=2).verdict == "ALLOW"
        assert engine.evaluate(request(state=at), [live], risk_threshold=2).verdict == "DENY"


@pytest.mark.parametrize("bad_time", [
    "20261217T000000Z",
    "2026-12-17T00:00:00+0000",
    "2026-W51-4T00:00:00Z",
    "2026-12-17T00:00:00",
    "\ud800",
])
def test_f061_invalid_timestamp_forms_are_malformed_grants(bad_time: str) -> None:
    decision = make_engine().evaluate(request(), [grant("bad", expires_at=bad_time)], risk_threshold=2)
    assert decision.verdict == "DENY"
    assert "malformed grant" in decision.reason


@pytest.mark.parametrize("value", ["secrets", b"secrets", bytearray(b"secrets")])
@pytest.mark.parametrize("parameter", ["always_human", "allowed_workspaces"])
def test_f077_bare_string_like_constructor_inputs_rejected(parameter: str, value) -> None:
    kwargs = {parameter: value}
    with pytest.raises(TypeError, match=parameter):
        PolicyEngine(Registry(), **kwargs)


@pytest.mark.parametrize("bad_entry", [None, "", "\ud800", 7])
@pytest.mark.parametrize("parameter", ["always_human", "allowed_workspaces"])
def test_f077_invalid_constructor_entries_rejected(parameter: str, bad_entry) -> None:
    kwargs = {parameter: (bad_entry,)}
    with pytest.raises(ValueError, match=parameter):
        PolicyEngine(Registry(), **kwargs)


@pytest.mark.parametrize("collection", [["/workspace/"], ("/workspace/",)])
def test_f077_valid_allowed_workspaces_list_and_tuple_preserved(collection) -> None:
    engine = PolicyEngine(Registry(), allowed_workspaces=collection)
    proposal = type("P", (), {})()
    from myceline.types import Proposal
    allowed = Proposal("p1", "r1", "run:a", "fs.read", "/workspace/file.txt", {})
    denied = Proposal("p2", "r1", "run:a", "fs.read", "/other/file.txt", {})
    assert engine.decide(allowed).verdict == "ALLOW"
    assert engine.decide(denied).verdict == "DENY"


@pytest.mark.parametrize("collection", [["secrets"], ("secrets",)])
def test_f077_valid_always_human_list_and_tuple_preserved(collection) -> None:
    engine = PolicyEngine(Registry(), always_human=collection)
    decision = engine.evaluate(request(capability=adapter("secrets.read")), [grant("g1", namespace="secrets")], risk_threshold=4)
    assert decision.verdict == "PARK"


# --- WO-AUDIT-002 NB-1 RFC3339 offset range regressions ---

@pytest.mark.parametrize("bad_offset", ["+00:60", "+01:99", "+24:00", "-24:00", "+23:60"])
def test_audit_nb1_invalid_offset_minutes_and_hours_rejected(bad_offset: str) -> None:
    item = grant("bad-offset")
    item["issued_at"] = f"2026-12-15T00:00:00{bad_offset}"
    decision = make_engine().evaluate(request(), [item], risk_threshold=2)
    assert decision.verdict == "DENY" and "malformed grant" in decision.reason


@pytest.mark.parametrize("good_offset", ["+00:59", "+23:59", "-23:59", "-00:00"])
def test_audit_nb1_valid_offset_boundaries_accepted(good_offset: str) -> None:
    item = grant("good-offset")
    item["issued_at"] = f"2026-12-15T00:00:00{good_offset}"
    decision = make_engine().evaluate(request(), [item], risk_threshold=2)
    assert decision.verdict == "ALLOW"


def test_audit_nb1_invalid_condition_and_state_time_rejected() -> None:
    bad_condition = grant("bad-condition", condition={"type": "before_deadline", "value": "2026-12-17T00:00:00+00:60"})
    assert make_engine().evaluate(request(), [bad_condition], risk_threshold=2).verdict == "DENY"
    bad_state = PolicyState(now_utc="2026-12-16T00:00:00+00:60")
    assert make_engine().evaluate(request(state=bad_state), [grant("g")], risk_threshold=2).verdict == "DENY"


def test_audit_reaudit5_fs_write_content_is_opaque_for_policy_hash() -> None:
    write_adapter = CapabilityAdapter(
        namespace="fs.write",
        input_schema={"type": "object", "properties": {"content": {"type": "string"}}, "required": ["content"], "additionalProperties": False},
        preconditions=(), postconditions=(), dry_run=False, risk_class=1,
        reversibility="reversible", egress=False, resource_pattern="*",
    )
    engine = make_engine()
    grants = [grant("g-write", namespace="fs.write")]
    first = engine.evaluate(request(capability=write_adapter, args={"content": "a//b"}), grants, risk_threshold=4)
    second = engine.evaluate(request(capability=write_adapter, args={"content": "a/b"}), grants, risk_threshold=4)
    assert first.verdict == second.verdict == "ALLOW"
    assert first.verdict_hash != second.verdict_hash
