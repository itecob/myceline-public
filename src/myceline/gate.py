"""Full Gate enforcement for Phase 2.4 with strict Gate-to-Broker authority."""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import sqlite3
from fractions import Fraction
from pathlib import Path
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Literal

from .canonical import ENVELOPE_SCHEMA_VERSION, LEGACY_ENVELOPE_SCHEMA_VERSION
from .broker import (
    Broker,
    BrokerDenied,
    BrokerResult,
    BrokerToken,
    FrozenAuthorizedEnvelope,
    GateAuthority,
    GateDispatchAuthorization,
    authorization_hash,
    compute_envelope_hash,
)
from .floor import FloorEnforcer, FloorEnvelope, FloorResult, FloorState, _envelope_hash as floor_envelope_hash
from .journal import Journal
from .policy import (
    Grant,
    PolicyDecision,
    PolicyEngine,
    PolicyRequest,
    PolicyState,
    TaskContract,
    _adapter_payload,
    _canonicalize_arguments,
    _canonicalize_text,
    _canonicalize_value,
    _grant_payload,
    _parse_grant,
    _parse_grants,
    _parse_typed_grant,
    _parse_utc,
    _safe_text,
    _safe_value,
)
from .registry import CapabilityAdapter, CapabilityNotFound, CapabilityRegistry
from .state_store import StateAlreadyExists, StateNotFound, StateStore
from .types import Decision, MalformedProposal, Proposal


_MAX_ENVELOPE_BYTES = 1_048_576
_MAX_CONTEXT_DEPTH = 64
_MAX_GRANT_BYTES = 262_144
_MAX_GRANT_DEPTH = 32
_MAX_GRANT_COUNT = 1024
_VALID_VERDICTS = {"ALLOW", "DENY", "PARK"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class GateContext:
    run_id: str
    principal: str
    contract: TaskContract
    policy_version: str
    expected_state: str
    state_version: int
    risk_threshold: int
    grants: Sequence[Grant | Mapping[str, Any]] | None
    floor_state: FloorState
    request_id: str


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    envelope_hash: str
    expires_at: str
    approved_by: str


@dataclass(frozen=True)
class GateOutcome:
    status: Literal["DISPATCHED", "BLOCKED", "PARKED", "RECONCILING"]
    reason: str
    invariant_id: str | None
    envelope_hash: str
    dispatch_owner: str | None
    verdict_hash: str | None


@dataclass(frozen=True)
class ValidatorVerdict:
    verdict: Literal["PASS", "FAIL"]
    envelope_hash: str


@dataclass(frozen=True)
class _FrozenEnvelope:
    proposal_id: str
    run_id: str
    principal: str
    capability: str
    resource: str
    destination: str | None
    arguments_json: str
    contract_id: str
    allowed_phases: tuple[str, ...]
    allowed_capabilities: tuple[str, ...]
    policy_version: str
    expected_state: str
    state_version: int
    risk_threshold: int
    request_id: str
    floor_taint: Literal["clean", "tainted"]
    floor_context_json: str
    floor_tainted_sources: tuple[str, ...]
    grants_json: str | None
    envelope_hash: str
    canonicalization_profile: str | None = None
    schema_version: str = LEGACY_ENVELOPE_SCHEMA_VERSION

    @property
    def arguments(self) -> dict[str, Any]:
        return json.loads(self.arguments_json)

    @property
    def floor_state(self) -> FloorState:
        return FloorState(
            taint=self.floor_taint,
            context=json.loads(self.floor_context_json),
            tainted_sources=self.floor_tainted_sources,
        )

    @property
    def grants(self) -> Any:
        return None if self.grants_json is None else _restore_grants(json.loads(self.grants_json))


class _GateBlock(Exception):
    def __init__(self, reason: str, invariant_id: str | None = None, verdict_hash: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.invariant_id = invariant_id
        self.verdict_hash = verdict_hash


class _UnsupportedSchema(Exception):
    """Raised when a registered schema cannot be evaluated fail-closed."""


def _valid_text(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _safe_text_value(value: Any) -> str:
    text = value if isinstance(value, str) else str(value)
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _canonical_json_text(value: Any, field: str, *, max_bytes: int, max_depth: int, max_items: int = 10_000) -> str:
    _check_json_bounds(value, field, 0, max_depth, set(), max_items)
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as error:
        raise _GateBlock(f"{field} is not canonical JSON", "noncanonical_envelope") from error
    if len(text.encode("utf-8")) > max_bytes:
        raise _GateBlock(f"{field} exceeds maximum size", "oversized_envelope")
    return text


def _check_json_bounds(value: Any, field: str, depth: int, max_depth: int, active: set[int], max_items: int) -> None:
    if depth > max_depth:
        raise _GateBlock(f"{field} exceeds maximum depth", "oversized_envelope")
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _GateBlock(f"{field} contains non-finite number", "noncanonical_envelope")
        return
    if isinstance(value, str):
        if value != "" and not _valid_text(value):
            raise _GateBlock(f"{field} contains invalid UTF-8", "noncanonical_envelope")
        return
    if isinstance(value, (list, tuple, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            raise _GateBlock(f"{field} contains a cycle", "noncanonical_envelope")
        active.add(id(value))
        try:
            items = value.items() if isinstance(value, Mapping) else enumerate(value)
            count = 0
            for key, item in items:
                count += 1
                if count > max_items:
                    raise _GateBlock(f"{field} exceeds maximum item count", "oversized_envelope")
                if isinstance(value, Mapping) and not _valid_text(key):
                    raise _GateBlock(f"{field} keys must be non-empty UTF-8 strings", "noncanonical_envelope")
                _check_json_bounds(item, field, depth + 1, max_depth, active, max_items)
        finally:
            active.remove(id(value))
        return
    raise _GateBlock(f"{field} contains non-JSON value", "noncanonical_envelope")


def _freeze_context(value: Any, depth: int = 0, active: set[int] | None = None) -> Any:
    if depth > _MAX_CONTEXT_DEPTH:
        raise _GateBlock("floor context exceeds maximum depth", "noncanonical_context")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _GateBlock("floor context contains non-finite number", "noncanonical_context")
        return value
    if isinstance(value, str):
        if value != "" and not _valid_text(value):
            raise _GateBlock("floor context contains invalid UTF-8", "noncanonical_context")
        return value
    if isinstance(value, (list, tuple, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            raise _GateBlock("floor context contains a cycle", "noncanonical_context")
        active.add(id(value))
        try:
            if isinstance(value, Mapping):
                result: dict[str, Any] = {}
                for key, item in value.items():
                    if not _valid_text(key):
                        raise _GateBlock("floor context keys must be non-empty UTF-8 strings", "noncanonical_context")
                    result[key] = _freeze_context(item, depth + 1, active)
                return result
            return [_freeze_context(item, depth + 1, active) for item in value]
        finally:
            active.remove(id(value))
    raise _GateBlock("floor context contains non-JSON value", "noncanonical_context")


def _grant_to_snapshot(grant: Grant) -> dict[str, Any]:
    return {
        "kind": "grant",
        "grant_id": grant.grant_id,
        "principal": grant.principal,
        "verdict": grant.verdict,
        "namespace": grant.namespace,
        "resource_pattern": grant.resource_pattern,
        "destination": grant.destination,
        "duration_type": grant.duration_type,
        "expires_at": grant.expires_at,
        "condition_type": grant.condition_type,
        "condition_value": grant.condition_value,
        "references": list(grant.references),
        "issued_by": grant.issued_by,
        "issued_at": grant.issued_at,
        "limits": {key: value for key, value in grant.limits},
        "four_eyes": grant.four_eyes,
        "notify": grant.notify,
        "step_up_auth": grant.step_up_auth,
        "floor_check": grant.floor_check,
        "envelope_hash": grant.envelope_hash,
    }


def _snapshot_grants(grants: Any) -> tuple[str | None, list[dict[str, Any]] | None]:
    if grants is None:
        return None, None
    if isinstance(grants, (str, bytes, bytearray)):
        raise _GateBlock("grants must be a sequence, not a string", "malformed_grant")
    try:
        items = list(grants)
    except TypeError as error:
        raise _GateBlock("grants must be a sequence", "malformed_grant") from error
    if len(items) > _MAX_GRANT_COUNT:
        raise _GateBlock("grant count exceeds maximum", "oversized_grants")
    snapshots: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if isinstance(item, Grant):
            parsed, error = _parse_typed_grant(item)
            if error:
                raise _GateBlock(f"malformed grant[{index}]: {error}", "malformed_grant")
            snapshots.append(_grant_to_snapshot(parsed or item))
        elif isinstance(item, Mapping):
            parsed, error = _parse_grant(item, index)
            if error:
                snapshots.append({"kind": "mapping", "value": dict(item)})
            else:
                snapshots.append(_grant_to_snapshot(parsed))
        else:
            raise _GateBlock(f"grant[{index}] must be a Grant or mapping", "malformed_grant")
    try:
        text = _canonical_json_text(snapshots, "grants", max_bytes=_MAX_GRANT_BYTES, max_depth=_MAX_GRANT_DEPTH, max_items=_MAX_GRANT_COUNT)
    except _GateBlock as block:
        if block.invariant_id in {"oversized_envelope", "noncanonical_envelope"}:
            raise _GateBlock(block.reason, "oversized_grants") from block
        raise
    return text, snapshots


def _restore_grants(snapshots: list[dict[str, Any]]) -> list[Any]:
    restored: list[Any] = []
    for item in snapshots:
        if item.get("kind") == "grant":
            limits = tuple(sorted((item.get("limits") or {}).items()))
            restored.append(Grant(
                grant_id=item["grant_id"], principal=item["principal"], verdict=item["verdict"],
                namespace=item["namespace"], resource_pattern=item.get("resource_pattern"),
                destination=item.get("destination"), duration_type=item.get("duration_type"),
                expires_at=item.get("expires_at"), condition_type=item.get("condition_type"),
                condition_value=item.get("condition_value"), references=tuple(item.get("references") or ()),
                issued_by=item["issued_by"], issued_at=item["issued_at"], limits=limits,
                four_eyes=bool(item.get("four_eyes")), notify=bool(item.get("notify")),
                step_up_auth=bool(item.get("step_up_auth")), floor_check=item.get("floor_check", "passed"),
                envelope_hash=item.get("envelope_hash"),
            ))
        else:
            restored.append(item.get("value"))
    return restored


def _type_matches(value: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_type_matches(value, item) for item in expected)
    if expected == "null": return value is None
    if expected == "boolean": return isinstance(value, bool)
    if expected == "integer":
        if isinstance(value, bool): return False
        if isinstance(value, int): return True
        return isinstance(value, float) and math.isfinite(value) and value.is_integer()
    if expected == "number": return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string": return isinstance(value, str)
    if expected == "array": return isinstance(value, list)
    if expected == "object": return isinstance(value, dict)
    return False


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_json_equal(left[k], right[k]) for k in left)
    return left == right


def _contains_ref(value: Any, depth: int = 0) -> bool:
    if depth > 64:
        return True
    if isinstance(value, Mapping):
        if "$ref" in value:
            return True
        return any(_contains_ref(item, depth + 1) for item in value.values())
    if isinstance(value, list):
        return any(_contains_ref(item, depth + 1) for item in value)
    return False


_SUPPORTED_SCHEMA_KEYWORDS = {
    "$schema", "$id", "$defs", "title", "description", "default", "examples",
    "type", "enum", "const", "properties", "required", "additionalProperties",
    "patternProperties", "propertyNames", "minProperties", "maxProperties",
    "dependentRequired", "dependentSchemas", "items", "prefixItems", "minItems",
    "maxItems", "uniqueItems", "contains", "minLength", "maxLength", "pattern",
    "format", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "multipleOf", "allOf", "anyOf", "oneOf", "not",
}


def _schema_valid(value: Any, schema: Any, depth: int = 0) -> bool:
    if schema is True:
        return True
    if schema is False:
        return False
    if depth > 64 or not isinstance(schema, dict):
        raise _UnsupportedSchema("schema must be an object or boolean")
    for key in schema:
        if key not in _SUPPORTED_SCHEMA_KEYWORDS:
            raise _UnsupportedSchema(f"unsupported schema keyword: {key}")
    if "const" in schema and not _json_equal(value, schema["const"]):
        return False
    if "enum" in schema and not any(_json_equal(value, item) for item in schema["enum"]):
        return False
    if "type" in schema and not _type_matches(value, schema["type"]):
        return False
    if "allOf" in schema and not all(_schema_valid(value, sub, depth + 1) for sub in schema["allOf"]):
        return False
    if "anyOf" in schema and not any(_schema_valid(value, sub, depth + 1) for sub in schema["anyOf"]):
        return False
    if "oneOf" in schema and sum(_schema_valid(value, sub, depth + 1) for sub in schema["oneOf"]) != 1:
        return False
    if "not" in schema and _schema_valid(value, schema["not"], depth + 1):
        return False
    if isinstance(value, str) and not _schema_valid_string(value, schema):
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool) and not _schema_valid_number(value, schema):
        return False
    if isinstance(value, list) and not _schema_valid_array(value, schema, depth):
        return False
    if isinstance(value, dict) and not _schema_valid_object(value, schema, depth):
        return False
    return True


def _schema_valid_string(value: str, schema: dict[str, Any]) -> bool:
    if "minLength" in schema and len(value) < schema["minLength"]: return False
    if "maxLength" in schema and len(value) > schema["maxLength"]: return False
    if "pattern" in schema:
        try:
            if re.search(schema["pattern"], value) is None: return False
        except re.error as error:
            raise _UnsupportedSchema("invalid schema pattern") from error
    fmt = schema.get("format")
    if fmt is not None:
        if fmt == "date-time":
            return _parse_utc(value) is not None
        if fmt == "uuid":
            return re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value) is not None
        raise _UnsupportedSchema(f"unsupported format: {fmt}")
    return True


def _schema_valid_number(value: Any, schema: dict[str, Any]) -> bool:
    if "minimum" in schema and value < schema["minimum"]: return False
    if "maximum" in schema and value > schema["maximum"]: return False
    if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]: return False
    if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]: return False
    if "multipleOf" in schema:
        multiple = schema["multipleOf"]
        if isinstance(multiple, bool) or not isinstance(multiple, (int, float)) or multiple <= 0 or (isinstance(multiple, float) and not math.isfinite(multiple)):
            raise _UnsupportedSchema("multipleOf must be a positive finite number")
        try:
            ratio = Fraction(str(value)) / Fraction(str(multiple))
        except (ValueError, ZeroDivisionError) as error:
            raise _UnsupportedSchema("multipleOf arithmetic failed") from error
        if ratio.denominator != 1:
            return False
    return True


def _schema_valid_array(value: list[Any], schema: dict[str, Any], depth: int) -> bool:
    if "minItems" in schema and len(value) < schema["minItems"]: return False
    if "maxItems" in schema and len(value) > schema["maxItems"]: return False
    if schema.get("uniqueItems") is True:
        for index, item in enumerate(value):
            if any(_json_equal(item, earlier) for earlier in value[:index]):
                return False
    prefix = schema.get("prefixItems")
    remaining = value
    if isinstance(prefix, list):
        for item, sub in zip(value, prefix):
            if not _schema_valid(item, sub, depth + 1): return False
        remaining = value[len(prefix):]
    items = schema.get("items")
    if isinstance(items, bool):
        if items is False and remaining:
            return False
    elif isinstance(items, dict):
        if not all(_schema_valid(item, items, depth + 1) for item in remaining): return False
    elif isinstance(items, list):
        if not all(_schema_valid(item, sub, depth + 1) for item, sub in zip(remaining, items)): return False
    elif items is not None:
        raise _UnsupportedSchema("unsupported items schema")
    if "contains" in schema:
        if not any(_schema_valid(item, schema["contains"], depth + 1) for item in value):
            return False
    return True


def _schema_valid_object(value: dict[str, Any], schema: dict[str, Any], depth: int) -> bool:
    if "minProperties" in schema and len(value) < schema["minProperties"]: return False
    if "maxProperties" in schema and len(value) > schema["maxProperties"]: return False
    required = schema.get("required", [])
    if any(key not in value for key in required): return False
    dependent = schema.get("dependentRequired", {})
    for key, needed in dependent.items():
        if key in value and any(item not in value for item in needed): return False
    dependent_schemas = schema.get("dependentSchemas", {})
    for key, sub in dependent_schemas.items():
        if key in value and not _schema_valid(value, sub, depth + 1): return False
    properties = schema.get("properties", {})
    patterns = schema.get("patternProperties", {})
    compiled: list[tuple[re.Pattern[str], Any]] = []
    for pattern, sub in patterns.items():
        try:
            compiled.append((re.compile(pattern), sub))
        except re.error as error:
            raise _UnsupportedSchema("invalid patternProperties regex") from error
    property_names = schema.get("propertyNames")
    if property_names is not None:
        for key in value:
            if not _schema_valid(key, property_names, depth + 1): return False
    additional = schema.get("additionalProperties", True)
    for key, item in value.items():
        matched = False
        if key in properties:
            matched = True
            if not _schema_valid(item, properties[key], depth + 1): return False
        for regex, sub in compiled:
            if regex.search(key) is not None:
                matched = True
                if not _schema_valid(item, sub, depth + 1): return False
        if matched:
            continue
        if additional is False:
            return False
        if isinstance(additional, (dict, bool)):
            if not _schema_valid(item, additional, depth + 1): return False
        else:
            raise _UnsupportedSchema("unsupported additionalProperties schema")
    return True


class StructuralValidator:
    """Phase 2 structural validator stub: registry schema + reference checks."""

    def validate(self, envelope: _FrozenEnvelope, adapter: CapabilityAdapter | None = None) -> ValidatorVerdict:
        try:
            if adapter is None or _contains_ref(envelope.arguments):
                return ValidatorVerdict("FAIL", envelope.envelope_hash)
            if not _schema_valid(envelope.arguments, adapter.input_schema):
                return ValidatorVerdict("FAIL", envelope.envelope_hash)
            return ValidatorVerdict("PASS", envelope.envelope_hash)
        except Exception:
            return ValidatorVerdict("FAIL", envelope.envelope_hash)


class Gate:
    _ISOLATED_DEMO_SEAM = False

    def __init__(
        self,
        policy: PolicyEngine,
        journal: Journal,
        executor: Callable[[Proposal], Any],
        *,
        floor_enforcer: FloorEnforcer | None = None,
        registry: Any = None,
        state_store: StateStore | None = None,
        validator: Any = None,
        policy_version: str | None = None,
        postcondition: Callable[[Proposal, Any], bool] | None = None,
        broker: Broker | None = None,
        canonicalizer: Any = None,
    ) -> None:
        self._policy = policy
        self._journal = journal
        self._executor = executor
        self._floor = floor_enforcer or FloorEnforcer(journal=journal)
        self._registry = registry
        self._state_store = state_store
        self._validator = validator or StructuralValidator()
        self._policy_version = policy_version or getattr(policy, "policy_version", "v1")
        self._postcondition = postcondition
        self._canonicalizer = canonicalizer
        if canonicalizer is not None:
            if getattr(self._policy, "_canonicalizer", None) is None:
                self._policy._canonicalizer = canonicalizer
            if getattr(self._floor, "_canonicalizer", None) is None:
                self._floor._canonicalizer = canonicalizer
        self._isolated_demo_seam = bool(getattr(type(self), "_ISOLATED_DEMO_SEAM", False))
        if self._isolated_demo_seam and broker is not None:
            raise ValueError("isolated demo seam cannot be combined with a Broker")
        self._broker: Broker | None = None
        db_path = getattr(state_store, "db_path", None) if state_store is not None else None
        self._gate_authority: GateAuthority | None = None
        if db_path is not None and not self._isolated_demo_seam:
            self._gate_authority = GateAuthority(
                db_path,
                policy_version_provider=lambda: self._current_policy_version(),
                clock=lambda: self._now(),
            )
        if broker is not None:
            self.attach_broker(broker)

    @property
    def gate_authority(self) -> GateAuthority | None:
        """Gate-owned durable authority exposed to trusted Broker wiring only."""
        return self._gate_authority

    def attach_broker(self, broker: Broker) -> None:
        if self._isolated_demo_seam:
            raise ValueError("isolated demo seam cannot attach a Broker")
        if not isinstance(broker, Broker):
            raise TypeError("broker must be a Broker")
        if self._state_store is None:
            raise ValueError("broker integration requires a state store")
        db_path = Path(self._state_db_path()).resolve()
        if Path(broker.gate_authority.db_path).resolve() != db_path:
            raise ValueError("broker GateAuthority must use the Gate state store database")
        self._gate_authority = broker.gate_authority
        self._gate_authority.bind_live_authority(
            policy_version_provider=lambda: self._current_policy_version(),
            clock=lambda: self._now(),
        )
        self._broker = broker

    def dispatch(self, proposal: Proposal | dict[str, Any]) -> Decision:
        """Legacy Phase 2 dispatch is fail-closed and never executes directly.

        Policy denials remain journaled for compatibility, but any ALLOW (or other
        non-DENY) result is converted to DENY before recording. The executor is
        never invoked and no GateAuthority or Broker authority is minted.
        """
        try:
            proposal = self._coerce_proposal(proposal)
        except MalformedProposal as error:
            self._journal.append(self._malformed_rejection(proposal, error))
            raise
        try:
            policy_decision = self._policy.decide(proposal)
            if policy_decision.verdict == "DENY":
                decision = policy_decision
            else:
                decision = Decision(
                    proposal_id=policy_decision.proposal_id,
                    run_id=policy_decision.run_id,
                    verdict="DENY",
                    reason="legacy Gate.dispatch is disabled; use Gate.enforce with an attached Broker",
                    envelope_hash=policy_decision.envelope_hash,
                )
        except Exception as error:
            decision = Decision(
                proposal_id=proposal.proposal_id,
                run_id=proposal.run_id,
                verdict="DENY",
                reason=f"legacy Gate.dispatch is disabled; policy evaluation failed closed: {type(error).__name__}",
                envelope_hash=PolicyEngine.envelope_hash(proposal),
            )
        self._journal.append({
            "proposal_id": decision.proposal_id, "run_id": decision.run_id,
            "verdict": decision.verdict, "reason": decision.reason,
            "envelope_hash": decision.envelope_hash,
        })
        return decision

    def enforce(self, proposal: Proposal | dict[str, Any], context: GateContext,
                *, approval: ApprovalRecord | None = None) -> GateOutcome:
        try:
            envelope = self._freeze_envelope(proposal, context)
        except _GateBlock as block:
            return self._early_fault_outcome(context, proposal, block)
        except Exception as error:
            return self._early_fault_outcome(context, proposal, _GateBlock(f"gate freeze failed: {type(error).__name__}", "gate_fault"))
        try:
            return self._enforce_frozen(envelope, context, approval)
        except _GateBlock as block:
            return self._block(envelope, context, block.reason, block.invariant_id or "blocked", block.verdict_hash)
        except Exception as error:
            return self._block(envelope, context, f"gate enforcement failed closed: {type(error).__name__}", "gate_fault")

    def _enforce_frozen(self, envelope: _FrozenEnvelope, context: GateContext,
                        approval: ApprovalRecord | None) -> GateOutcome:
        if self._isolated_demo_seam and self._broker is not None:
            return self._block(envelope, context, "isolated demo seam cannot mint Broker authority", "demo_seam_broker_conflict", None)
        if not self._isolated_demo_seam and self._broker is None:
            return self._block(
                envelope, context,
                "strict Gate enforcement requires an attached Broker; broker-less execution is confined to the isolated demo seam",
                "broker_required", None,
            )
        if context.policy_version != self._current_policy_version():
            return self._block(envelope, context, "policy version mismatch", "policy_version_mismatch")
        if self._is_dispatch_claimed(envelope):
            return self._block(envelope, context, "dispatch already claimed for envelope", "duplicate_dispatch")
        if approval is not None:
            self._check_approval(approval, envelope)
        self._check_state(context)
        adapter = self._resolve_adapter(envelope.capability)
        validator_status, validator_invariant = self._run_validator(envelope, adapter)
        if validator_status != "PASS":
            return self._block(envelope, context, "validator rejected envelope", validator_invariant, None)
        decision = self._evaluate_policy(envelope, context, adapter)
        if decision.verdict == "DENY":
            return self._block(envelope, context, decision.reason, "policy_denied", decision.verdict_hash)
        floor_result = self._evaluate_floor(envelope, context)
        if floor_result.verdict == "VIOLATION":
            return self._block(envelope, context, floor_result.reason, floor_result.invariant_id or "floor_violation", decision.verdict_hash)
        if decision.verdict == "PARK":
            if approval is None:
                return self._park(envelope, context, decision.verdict_hash)
            self._check_approval(approval, envelope)
            self._check_state(context)
        return self._dispatch_after_verdicts(envelope, context, decision, approval)

    def _dispatch_after_verdicts(self, envelope: _FrozenEnvelope, context: GateContext,
                                  decision: PolicyDecision, approval: ApprovalRecord | None) -> GateOutcome:
        if self._state_store is None:
            return self._block(envelope, context, "state store unavailable", "state_store_unavailable", decision.verdict_hash)
        if self._isolated_demo_seam:
            if self._broker is not None:
                return self._block(envelope, context, "isolated demo seam cannot mint Broker authority", "demo_seam_broker_conflict", decision.verdict_hash)
        elif self._broker is None:
            return self._block(
                envelope, context,
                "strict Gate enforcement requires an attached Broker; broker-less execution is confined to the isolated demo seam",
                "broker_required", decision.verdict_hash,
            )
        owner = f"{context.run_id}:{context.request_id}"
        if self._is_dispatch_claimed(envelope):
            return self._block(envelope, context, "dispatch already claimed for envelope", "duplicate_dispatch", decision.verdict_hash)
        try:
            self._reserve_dispatch_ownership(envelope, context, approval, owner)
        except _GateBlock as block:
            return self._block(envelope, context, block.reason, block.invariant_id or "duplicate_dispatch", decision.verdict_hash)
        except Exception as error:
            return self._block(envelope, context, f"dispatch reservation failed: {type(error).__name__}", "dispatch_reservation_failed", decision.verdict_hash)
        try:
            self._journal_lifecycle("PREPARED", envelope, context, "ALLOW", decision.verdict_hash)
            self._journal.flush()
        except Exception as error:
            self._release_reservation(envelope, owner)
            return self._block(envelope, context, f"journal failed before dispatch: {type(error).__name__}", "journal_pre_dispatch_failed", decision.verdict_hash)
        try:
            if self._recompute_envelope_hash(envelope) != envelope.envelope_hash:
                raise _GateBlock("envelope snapshot changed after authorization", "snapshot_changed")
            active_decision, authorization, frozen_authorized = self._linearize_dispatch(envelope, context, approval, owner)
        except _GateBlock as block:
            terminal_hash = block.verdict_hash or decision.verdict_hash
            try:
                self._journal_lifecycle("DISPATCH_ABORTED", envelope, context, "DENY", terminal_hash)
            except Exception:
                pass
            return self._block(envelope, context, block.reason, block.invariant_id, terminal_hash)
        except Exception as error:
            return self._block(envelope, context, f"dispatch linearization failed: {type(error).__name__}", "dispatch_linearization_failed", decision.verdict_hash)
        try:
            self._journal_lifecycle("DISPATCHED", envelope, context, "ALLOW", active_decision.verdict_hash)
            self._journal.flush()
        except Exception:
            return GateOutcome(
                "RECONCILING", "dispatch journal failed after linearization", "journal_pre_dispatch_failed",
                envelope.envelope_hash, owner, active_decision.verdict_hash,
            )
        if self._broker is not None:
            return self._execute_broker_and_commit(envelope, context, active_decision, owner, authorization, frozen_authorized)
        return self._execute_and_commit(envelope, context, active_decision, owner)

    def _reserve_dispatch_ownership(self, envelope: _FrozenEnvelope, context: GateContext,
                                    approval: ApprovalRecord | None, owner: str) -> None:
        conn = sqlite3.connect(self._state_db_path(), timeout=5, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("BEGIN IMMEDIATE")
            self._check_legacy_ownership(conn, envelope)
            self._ensure_claim_tables(conn)
            try:
                conn.execute("INSERT INTO gate_dispatch_claims (envelope_hash, owner, request_id, state_version, expected_state, policy_version, approval_hash, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                    envelope.envelope_hash, owner, context.request_id, context.state_version,
                    context.expected_state, envelope.policy_version,
                    self._approval_hash(approval) if approval is not None else None,
                    self._now().isoformat().replace("+00:00", "Z"), "RESERVED",
                ))
            except sqlite3.IntegrityError as error:
                raise _GateBlock("dispatch already claimed for envelope", "duplicate_dispatch") from error
            conn.execute("COMMIT")
        except _GateBlock:
            conn.execute("ROLLBACK")
            raise
        except Exception as error:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise _GateBlock(f"dispatch reservation failed: {type(error).__name__}", "dispatch_reservation_failed") from error
        finally:
            conn.close()

    def _linearize_dispatch(self, envelope: _FrozenEnvelope, context: GateContext,
                            approval: ApprovalRecord | None, owner: str) -> tuple[PolicyDecision, GateDispatchAuthorization | None, FrozenAuthorizedEnvelope | None]:
        if self._isolated_demo_seam and self._broker is not None:
            raise _GateBlock("isolated demo seam cannot mint Broker authority", "demo_seam_broker_conflict")
        if not self._isolated_demo_seam and self._broker is None:
            raise _GateBlock("strict Gate enforcement requires an attached Broker", "broker_required")
        conn = sqlite3.connect(self._state_db_path(), timeout=5, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("BEGIN IMMEDIATE")
            self._check_legacy_ownership(conn, envelope)
            row = conn.execute("SELECT owner, status FROM gate_dispatch_claims WHERE envelope_hash = ?", (envelope.envelope_hash,)).fetchone()
            if row is None:
                raise _GateBlock("dispatch reservation missing", "dispatch_claim_unavailable")
            if row[0] != owner:
                raise _GateBlock("dispatch claim owner mismatch", "dispatch_claim_mismatch")
            if row[1] != "RESERVED":
                raise _GateBlock("dispatch already accepted for envelope", "duplicate_dispatch")
            self._assert_linearized_state(conn, context)
            if self._current_policy_version() != envelope.policy_version:
                raise _GateBlock("policy version changed before dispatch", "policy_version_mismatch")
            current = self._revalidate_time_sensitive_policy(envelope, context, approval)
            self._assert_linearized_approval(approval, envelope, current)
            floor_result = self._evaluate_floor(envelope, context)
            if floor_result.verdict == "VIOLATION":
                raise _GateBlock(floor_result.reason, floor_result.invariant_id or "floor_violation")
            if self._current_policy_version() != envelope.policy_version:
                raise _GateBlock("policy version changed before dispatch", "policy_version_mismatch")
            current = self._revalidate_time_sensitive_policy(envelope, context, approval)
            self._assert_linearized_approval(approval, envelope, current)
            deadline = self._policy_authorization_deadline(envelope, current, approval)
            self._assert_deadline_value(deadline, current)
            floor_result = self._evaluate_floor(envelope, context)
            if floor_result.verdict == "VIOLATION":
                raise _GateBlock(floor_result.reason, floor_result.invariant_id or "floor_violation")
            if self._current_policy_version() != envelope.policy_version:
                raise _GateBlock("policy version changed before dispatch", "policy_version_mismatch")
            self._assert_linearized_approval(approval, envelope, current)
            self._assert_deadline_value(deadline, current)
            if approval is not None and current.verdict == "PARK":
                try:
                    conn.execute("INSERT INTO gate_approval_uses (approval_hash, envelope_hash, approved_by, used_at) VALUES (?, ?, ?, ?)", (
                        self._approval_hash(approval), envelope.envelope_hash, approval.approved_by,
                        self._now().isoformat().replace("+00:00", "Z"),
                    ))
                except sqlite3.IntegrityError as error:
                    raise _GateBlock("approval replay rejected", "approval_replay") from error
            if self._current_policy_version() != envelope.policy_version:
                raise _GateBlock("policy version changed before dispatch", "policy_version_mismatch")
            self._assert_linearized_approval(approval, envelope, current)
            self._assert_deadline_value(deadline, current)
            registration = None
            if self._broker is not None:
                registration = self._broker.adapter_registry.for_capability(envelope.capability)
                if registration is None:
                    raise _GateBlock("broker adapter unregistered", "broker_adapter_unregistered")
            cursor = conn.execute("UPDATE gate_dispatch_claims SET status = 'ACCEPTED' WHERE envelope_hash = ? AND owner = ? AND status = 'RESERVED'", (envelope.envelope_hash, owner))
            if cursor.rowcount != 1:
                raise _GateBlock("dispatch claim could not be accepted", "dispatch_claim_mismatch")
            authorization: GateDispatchAuthorization | None = None
            frozen_authorized: FrozenAuthorizedEnvelope | None = None
            if self._broker is not None:
                if self._gate_authority is None:
                    raise _GateBlock("broker authority unavailable", "broker_authority_unavailable")
                issued_at = self._now().astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
                deadline_text = None if deadline is None else deadline.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
                approval_hash = self._approval_hash(approval) if approval is not None else None
                authorization_draft = GateDispatchAuthorization(
                    authorization_id=secrets.token_hex(16),
                    authorization_hash="",
                    envelope_hash=envelope.envelope_hash,
                    dispatch_owner=owner,
                    run_id=envelope.run_id,
                    request_id=envelope.request_id,
                    principal=envelope.principal,
                    policy_version=envelope.policy_version,
                    capability=envelope.capability,
                    resource=envelope.resource,
                    destination=envelope.destination,
                    audience=registration.adapter_id,
                    verdict_hash=current.verdict_hash,
                    approval_hash=approval_hash,
                    authorization_deadline=deadline_text,
                    state_version=envelope.state_version,
                    issued_at_utc=issued_at,
                )
                authorization = replace(authorization_draft, authorization_hash=authorization_hash(authorization_draft))
                frozen_authorized = self._frozen_authorized_envelope(envelope, authorization, registration.adapter_id)
                if compute_envelope_hash(frozen_authorized) != envelope.envelope_hash:
                    raise _GateBlock("authorized envelope hash mismatch", "envelope_hash_mismatch")
                try:
                    self._gate_authority.record_authorization(conn, authorization, frozen_authorized)
                except BrokerDenied as error:
                    raise _GateBlock(f"broker authorization failed: {error.reason_code}", "broker_authorization_failed") from error
            conn.execute("COMMIT")
            return current, authorization, frozen_authorized
        except _GateBlock:
            conn.execute("ROLLBACK")
            raise
        except Exception as error:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise _GateBlock(f"dispatch linearization failed: {type(error).__name__}", "dispatch_linearization_failed") from error
        finally:
            conn.close()

    @staticmethod
    def _check_legacy_ownership(conn: sqlite3.Connection, envelope: _FrozenEnvelope) -> None:
        row = conn.execute("SELECT 1 FROM state_objects WHERE object_id = ?", (f"dispatch:{envelope.envelope_hash}",)).fetchone()
        if row is not None:
            raise _GateBlock("dispatch already claimed by legacy owner", "duplicate_dispatch")

    def _ensure_claim_tables(self, conn: sqlite3.Connection) -> None:
        if not self._isolated_demo_seam:
            GateAuthority.ensure_schema(conn)
        conn.execute("CREATE TABLE IF NOT EXISTS gate_dispatch_claims (envelope_hash TEXT PRIMARY KEY, owner TEXT NOT NULL, request_id TEXT NOT NULL, state_version INTEGER NOT NULL, expected_state TEXT NOT NULL, policy_version TEXT NOT NULL, approval_hash TEXT, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'RESERVED')")
        try:
            conn.execute("ALTER TABLE gate_dispatch_claims ADD COLUMN status TEXT NOT NULL DEFAULT 'RESERVED'")
        except sqlite3.OperationalError:
            pass
        conn.execute("CREATE TABLE IF NOT EXISTS gate_approval_uses (approval_hash TEXT PRIMARY KEY, envelope_hash TEXT NOT NULL, approved_by TEXT NOT NULL, used_at TEXT NOT NULL)")

    def _release_reservation(self, envelope: _FrozenEnvelope, owner: str) -> None:
        try:
            conn = sqlite3.connect(self._state_db_path(), timeout=5, isolation_level=None)
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM gate_dispatch_claims WHERE envelope_hash = ? AND owner = ? AND status = 'RESERVED'", (envelope.envelope_hash, owner))
                conn.execute("COMMIT")
            finally:
                conn.close()
        except Exception:
            pass

    def _policy_authorization_deadline(self, envelope: _FrozenEnvelope, decision: PolicyDecision,
                                       approval: ApprovalRecord | None) -> datetime | None:
        deadlines: list[datetime] = []
        if approval is not None:
            approval_expiry = _parse_utc(approval.expires_at)
            if approval_expiry is not None:
                deadlines.append(approval_expiry)
        parsed, error = _parse_grants(envelope.grants)
        if error or parsed is None:
            return min(deadlines) if deadlines else None
        selected = [grant for grant in parsed if grant.grant_id == decision.matched_rule_id]
        if not selected:
            selected = parsed
        for grant in selected:
            if grant.expires_at:
                expiry = _parse_utc(grant.expires_at)
                if expiry is not None:
                    deadlines.append(expiry)
            if grant.condition_type == "before_deadline" and grant.condition_value:
                deadline = _parse_utc(grant.condition_value)
                if deadline is not None:
                    deadlines.append(deadline)
        return min(deadlines) if deadlines else None

    def _assert_deadline_value(self, deadline: datetime | None, decision: PolicyDecision) -> None:
        if deadline is not None and self._now() >= deadline:
            raise _GateBlock(
                "time-sensitive policy authorization expired before dispatch acceptance",
                "policy_authorization_expired",
                verdict_hash=decision.verdict_hash,
            )

    def _assert_policy_deadline(self, envelope: _FrozenEnvelope, decision: PolicyDecision,
                                approval: ApprovalRecord | None) -> None:
        deadline = self._policy_authorization_deadline(envelope, decision, approval)
        self._assert_deadline_value(deadline, decision)

    def _revalidate_time_sensitive_policy(self, envelope: _FrozenEnvelope, context: GateContext,
                                           approval: ApprovalRecord | None) -> PolicyDecision:
        adapter = self._resolve_adapter(envelope.capability)
        current = self._evaluate_policy(envelope, context, adapter)
        if current.verdict == "DENY":
            raise _GateBlock(current.reason, "policy_denied", verdict_hash=current.verdict_hash)
        if current.verdict == "PARK" and approval is None:
            raise _GateBlock("approval missing for parked envelope", "approval_missing", verdict_hash=current.verdict_hash)
        return current

    def _assert_linearized_state(self, conn: sqlite3.Connection, context: GateContext) -> None:
        row = conn.execute("SELECT version, state_json FROM state_objects WHERE object_id = ?", (context.run_id,)).fetchone()
        if row is None:
            raise _GateBlock("state unavailable", "state_unavailable")
        version, state_json = row
        if version != context.state_version:
            raise _GateBlock("state version mismatch", "state_version_mismatch")
        try:
            phase = json.loads(state_json).get("phase")
        except Exception as error:
            raise _GateBlock("state record is malformed", "state_unavailable") from error
        if phase != context.expected_state:
            raise _GateBlock("state phase mismatch", "state_mismatch")

    def _assert_linearized_approval(self, approval: ApprovalRecord | None, envelope: _FrozenEnvelope,
                                    decision: PolicyDecision) -> None:
        if approval is not None:
            self._check_approval(approval, envelope)
        elif decision.verdict == "PARK":
            raise _GateBlock("approval missing for parked envelope", "approval_missing")

    @staticmethod
    def _approval_hash(approval: ApprovalRecord) -> str:
        return hashlib.sha256(approval.approval_id.encode("utf-8")).hexdigest()

    def _state_db_path(self) -> str:
        path = getattr(self._state_store, "db_path", None)
        if path is None:
            raise _GateBlock("state store database unavailable", "state_store_unavailable")
        return str(path)

    @staticmethod
    def _frozen_authorized_envelope(envelope: _FrozenEnvelope, authorization: GateDispatchAuthorization,
                                    audience: str) -> FrozenAuthorizedEnvelope:
        return FrozenAuthorizedEnvelope(
            authorization_id=authorization.authorization_id,
            authorization_hash=authorization.authorization_hash,
            envelope_hash=envelope.envelope_hash,
            proposal_id=envelope.proposal_id,
            run_id=envelope.run_id,
            principal=envelope.principal,
            capability=envelope.capability,
            resource=envelope.resource,
            arguments_json=envelope.arguments_json,
            destination=envelope.destination,
            contract_id=envelope.contract_id,
            allowed_phases=tuple(envelope.allowed_phases),
            allowed_capabilities=tuple(envelope.allowed_capabilities),
            policy_version=envelope.policy_version,
            expected_state=envelope.expected_state,
            state_version=envelope.state_version,
            risk_threshold=envelope.risk_threshold,
            request_id=envelope.request_id,
            floor_taint=envelope.floor_taint,
            floor_context_json=envelope.floor_context_json,
            floor_tainted_sources=tuple(envelope.floor_tainted_sources),
            grants_json=envelope.grants_json,
            approval_hash=authorization.approval_hash,
            audience=audience,
            canonicalization_profile=envelope.canonicalization_profile,
            schema_version=envelope.schema_version,
        )

    def _execute_broker_and_commit(self, envelope: _FrozenEnvelope, context: GateContext,
                                   decision: PolicyDecision, owner: str,
                                   authorization: GateDispatchAuthorization | None,
                                   frozen_authorized: FrozenAuthorizedEnvelope | None) -> GateOutcome:
        if self._broker is None or authorization is None:
            self._record_reconciling(envelope, context, "broker authorization unavailable", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker authorization unavailable", "broker_authorization_unavailable", envelope.envelope_hash, owner, decision.verdict_hash)
        try:
            minted = self._broker.mint(authorization)
        except Exception:
            self._record_reconciling(envelope, context, "broker mint failed", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker mint failed", "broker_mint_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        if isinstance(minted, BrokerResult):
            reason_code = minted.reason_code if isinstance(minted.reason_code, str) else "denied"
            self._record_reconciling(envelope, context, f"broker mint denied: {reason_code}", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker mint denied", f"broker_mint_{reason_code}", envelope.envelope_hash, owner, decision.verdict_hash)
        if not isinstance(minted, BrokerToken):
            self._record_reconciling(envelope, context, "broker mint returned invalid result", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker mint returned invalid result", "broker_mint_invalid", envelope.envelope_hash, owner, decision.verdict_hash)
        registration = self._broker.adapter_registry.for_audience(minted.audience)
        if registration is None:
            self._record_reconciling(envelope, context, "broker callback unavailable", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker callback unavailable", "broker_callback_unavailable", envelope.envelope_hash, owner, decision.verdict_hash)
        try:
            result = self._broker.with_credential(minted, registration.callback)
        except Exception:
            self._record_reconciling(envelope, context, "broker dispatch raised", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker dispatch raised", "broker_dispatch_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        if not isinstance(result, BrokerResult) or result.status != "SUCCEEDED":
            reason_code = result.reason_code if isinstance(result, BrokerResult) and isinstance(result.reason_code, str) else "invalid_result"
            self._record_reconciling(envelope, context, f"broker dispatch unresolved: {reason_code}", decision.verdict_hash)
            return GateOutcome("RECONCILING", "broker dispatch did not succeed", f"broker_{reason_code}", envelope.envelope_hash, owner, decision.verdict_hash)
        frozen_proposal = self._frozen_proposal(envelope)
        try:
            self._journal_lifecycle("RESULT_RECORDED", envelope, context, "ALLOW", decision.verdict_hash)
        except Exception:
            return GateOutcome("RECONCILING", "result journal failed after dispatch", "journal_post_dispatch_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        verifier = getattr(self._broker, "execution_verifier", None)
        if not callable(verifier) or not isinstance(frozen_authorized, FrozenAuthorizedEnvelope):
            self._record_reconciling(envelope, context, "mandatory brokered-result verifier unavailable", decision.verdict_hash)
            return GateOutcome("RECONCILING", "mandatory brokered-result verifier unavailable", "broker_verifier_unavailable", envelope.envelope_hash, owner, decision.verdict_hash)
        try:
            verified = bool(verifier(frozen_authorized, result))
        except Exception:
            verified = False
        if not verified:
            self._record_reconciling(envelope, context, "brokered-result verification failed", decision.verdict_hash)
            return GateOutcome("RECONCILING", "brokered-result verification failed; state not committed", "verification_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        try:
            self._journal_lifecycle("VERIFIED", envelope, context, "ALLOW", decision.verdict_hash)
            new_state = {"phase": "COMMITTED", "last_envelope_hash": envelope.envelope_hash, "last_request_id": context.request_id}
            self._state_store.compare_and_swap(context.run_id, context.state_version, new_state, "orchestrator")
            self._journal_lifecycle("COMMITTED", envelope, context, "ALLOW", decision.verdict_hash)
        except Exception as error:
            self._record_reconciling(envelope, context, f"post-dispatch verification/commit failed: {type(error).__name__}", decision.verdict_hash)
            return GateOutcome("RECONCILING", "post-dispatch verification or state commit failed", "post_dispatch_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        return GateOutcome("DISPATCHED", "envelope dispatched and verified", None, envelope.envelope_hash, owner, decision.verdict_hash)

    def _execute_and_commit(self, envelope: _FrozenEnvelope, context: GateContext,
                             decision: PolicyDecision, owner: str) -> GateOutcome:
        if not self._isolated_demo_seam or self._broker is not None:
            return self._block(
                envelope, context,
                "legacy execution path is confined to the isolated demo seam",
                "broker_required", decision.verdict_hash,
            )
        frozen_proposal = self._frozen_proposal(envelope)
        try:
            result = self._executor(frozen_proposal)
        except Exception as error:
            self._record_reconciling(envelope, context, f"executor raised: {type(error).__name__}", decision.verdict_hash)
            return GateOutcome("RECONCILING", "executor outcome ambiguous", "executor_ambiguous", envelope.envelope_hash, owner, decision.verdict_hash)
        try:
            self._journal_lifecycle("RESULT_RECORDED", envelope, context, "ALLOW", decision.verdict_hash)
        except Exception:
            return GateOutcome("RECONCILING", "result journal failed after dispatch", "journal_post_dispatch_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        if not self._verify_postcondition(frozen_proposal, result):
            self._record_reconciling(envelope, context, "postcondition verification failed", decision.verdict_hash)
            return GateOutcome("RECONCILING", "postcondition verification failed; state not committed", "verification_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        try:
            self._journal_lifecycle("VERIFIED", envelope, context, "ALLOW", decision.verdict_hash)
            new_state = {"phase": "COMMITTED", "last_envelope_hash": envelope.envelope_hash, "last_request_id": context.request_id}
            self._state_store.compare_and_swap(context.run_id, context.state_version, new_state, "orchestrator")
            self._journal_lifecycle("COMMITTED", envelope, context, "ALLOW", decision.verdict_hash)
        except Exception as error:
            self._record_reconciling(envelope, context, f"post-dispatch verification/commit failed: {type(error).__name__}", decision.verdict_hash)
            return GateOutcome("RECONCILING", "post-dispatch verification or state commit failed", "post_dispatch_failed", envelope.envelope_hash, owner, decision.verdict_hash)
        return GateOutcome("DISPATCHED", "envelope dispatched and verified", None, envelope.envelope_hash, owner, decision.verdict_hash)

    def _freeze_envelope(self, proposal: Proposal | dict[str, Any], context: GateContext) -> _FrozenEnvelope:
        self._validate_context(context)
        try:
            coerced = self._coerce_proposal(proposal)
        except MalformedProposal as error:
            raise _GateBlock(f"malformed proposal: {error}", "malformed_proposal") from error
        if coerced.run_id != context.run_id or coerced.principal != context.principal:
            raise _GateBlock("proposal identity does not match trusted context", "identity_mismatch")
        if self._canonicalizer is not None:
            try:
                resource, arguments = self._canonicalizer.canonicalize(coerced.capability, coerced.resource, coerced.arguments)
            except Exception as error:
                raise _GateBlock(getattr(error, "reason", type(error).__name__), "noncanonical_envelope") from error
        else:
            resource, error = _canonicalize_text(coerced.resource, "resource")
            if error:
                raise _GateBlock(error, "noncanonical_envelope")
            arguments, error = _canonicalize_arguments(coerced.arguments, "arguments", coerced.capability)
            if error or not isinstance(arguments, dict):
                raise _GateBlock(error or "arguments must be an object", "noncanonical_envelope")
        floor_state = self._freeze_floor_state(context.floor_state)
        grants_json, _ = _snapshot_grants(context.grants)
        destination: str | None = None
        try:
            destination_adapter = self._resolve_adapter(coerced.capability)
        except _GateBlock:
            destination_adapter = None
        if destination_adapter is not None and destination_adapter.egress:
            candidate_destination = arguments.get("destination")
            if isinstance(candidate_destination, str) and candidate_destination:
                destination = candidate_destination
        contract = context.contract
        schema_version = self._canonicalizer.schema_version if self._canonicalizer is not None else LEGACY_ENVELOPE_SCHEMA_VERSION
        profile_id = self._canonicalizer.profile_id if self._canonicalizer is not None else None
        payload = {
            "schema": schema_version, "proposal_id": coerced.proposal_id,
            "run_id": context.run_id, "principal": context.principal,
            "capability": coerced.capability, "resource": resource,
            "destination": destination,
            "arguments_json": _canonical_json_text(arguments, "arguments", max_bytes=_MAX_ENVELOPE_BYTES, max_depth=_MAX_CONTEXT_DEPTH),
            "contract_id": contract.contract_id, "allowed_phases": list(contract.allowed_phases),
            "allowed_capabilities": list(contract.allowed_capabilities),
            "policy_version": context.policy_version, "expected_state": context.expected_state,
            "state_version": context.state_version, "risk_threshold": context.risk_threshold,
            "request_id": context.request_id, "floor_state": {
                "taint": floor_state.taint, "context_json": _canonical_json_text(floor_state.context, "floor context", max_bytes=_MAX_ENVELOPE_BYTES, max_depth=_MAX_CONTEXT_DEPTH),
                "tainted_sources": list(floor_state.tainted_sources),
            },
            "grants_json": grants_json,
        }
        if schema_version == ENVELOPE_SCHEMA_VERSION:
            payload["canonicalization_profile"] = profile_id
        envelope_hash = _sha256_payload(payload)
        return _FrozenEnvelope(
            proposal_id=coerced.proposal_id, run_id=context.run_id, principal=context.principal,
            capability=coerced.capability, resource=resource, destination=destination, arguments_json=payload["arguments_json"],
            contract_id=contract.contract_id, allowed_phases=contract.allowed_phases,
            allowed_capabilities=contract.allowed_capabilities, policy_version=context.policy_version,
            expected_state=context.expected_state, state_version=context.state_version,
            risk_threshold=context.risk_threshold, request_id=context.request_id,
            floor_taint=floor_state.taint, floor_context_json=payload["floor_state"]["context_json"],
            floor_tainted_sources=floor_state.tainted_sources, grants_json=grants_json,
            envelope_hash=envelope_hash, canonicalization_profile=profile_id, schema_version=schema_version,
        )

    def _validate_context(self, context: Any) -> None:
        if not isinstance(context, GateContext):
            raise _GateBlock("context must be a GateContext", "invalid_context")
        for value in (context.run_id, context.principal, context.policy_version, context.expected_state, context.request_id):
            if not _valid_text(value):
                raise _GateBlock("gate context identifiers must be non-empty UTF-8 strings", "invalid_context")
        if isinstance(context.state_version, bool) or not isinstance(context.state_version, int) or context.state_version < 1:
            raise _GateBlock("state_version must be a positive integer", "invalid_context")
        if isinstance(context.risk_threshold, bool) or not isinstance(context.risk_threshold, int) or not 0 <= context.risk_threshold <= 4:
            raise _GateBlock("risk_threshold must be an integer from 0 to 4", "invalid_context")
        if not isinstance(context.contract, TaskContract):
            raise _GateBlock("contract must be a TaskContract", "invalid_context")
        if not isinstance(context.floor_state, FloorState):
            raise _GateBlock("floor_state must be a FloorState", "invalid_context")

    def _freeze_floor_state(self, state: FloorState) -> FloorState:
        if state.taint not in {"clean", "tainted"}:
            raise _GateBlock("floor state taint is invalid", "invalid_context")
        if not isinstance(state.tainted_sources, tuple) or any(not _valid_text(item) for item in state.tainted_sources):
            raise _GateBlock("floor state tainted_sources must be strings", "invalid_context")
        context = _freeze_context(state.context)
        if not isinstance(context, dict):
            raise _GateBlock("floor state context must be an object", "invalid_context")
        return FloorState(taint=state.taint, context=context, tainted_sources=tuple(state.tainted_sources))

    def _recompute_envelope_hash(self, envelope: _FrozenEnvelope) -> str:
        payload = {
            "schema": envelope.schema_version, "proposal_id": envelope.proposal_id,
            "run_id": envelope.run_id, "principal": envelope.principal,
            "capability": envelope.capability, "resource": envelope.resource,
            "destination": envelope.destination,
            "arguments_json": envelope.arguments_json, "contract_id": envelope.contract_id,
            "allowed_phases": list(envelope.allowed_phases), "allowed_capabilities": list(envelope.allowed_capabilities),
            "policy_version": envelope.policy_version, "expected_state": envelope.expected_state,
            "state_version": envelope.state_version, "risk_threshold": envelope.risk_threshold,
            "request_id": envelope.request_id, "floor_state": {
                "taint": envelope.floor_taint, "context_json": envelope.floor_context_json,
                "tainted_sources": list(envelope.floor_tainted_sources),
            },
            "grants_json": envelope.grants_json,
        }
        if envelope.schema_version == ENVELOPE_SCHEMA_VERSION:
            payload["canonicalization_profile"] = envelope.canonicalization_profile
        return _sha256_payload(payload)

    def _current_policy_version(self) -> str:
        return getattr(self._policy, "policy_version", self._policy_version)

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def _check_state(self, context: GateContext) -> Any:
        if self._state_store is None:
            raise _GateBlock("state store unavailable", "state_store_unavailable")
        try:
            record = self._state_store.get(context.run_id)
        except Exception as error:
            raise _GateBlock(f"state unavailable: {type(error).__name__}", "state_unavailable") from error
        if record.version != context.state_version:
            raise _GateBlock("state version mismatch", "state_version_mismatch")
        if record.state.get("phase") != context.expected_state:
            raise _GateBlock("state phase mismatch", "state_mismatch")
        return record

    def _is_dispatch_claimed(self, envelope: _FrozenEnvelope) -> bool:
        if self._state_store is None:
            return False
        try:
            conn = sqlite3.connect(self._state_db_path(), timeout=5)
            try:
                row = conn.execute("SELECT 1 FROM state_objects WHERE object_id = ?", (f"dispatch:{envelope.envelope_hash}",)).fetchone()
                if row is not None:
                    return True
                try:
                    row = conn.execute("SELECT 1 FROM gate_dispatch_claims WHERE envelope_hash = ?", (envelope.envelope_hash,)).fetchone()
                    return row is not None
                except sqlite3.OperationalError:
                    return False
            finally:
                conn.close()
        except Exception:
            return False

    def _resolve_adapter(self, capability: str) -> CapabilityAdapter:
        registry = self._registry if self._registry is not None else getattr(self._policy, "_registry", None)
        if registry is None:
            raise _GateBlock("capability registry unavailable", "registry_unavailable")
        try:
            if hasattr(registry, "resolve"):
                return registry.resolve(capability)
            if hasattr(registry, "_capabilities"):
                return registry._capabilities.resolve(capability)
        except Exception as error:
            raise _GateBlock(f"capability resolution failed: {type(error).__name__}", "capability_unavailable") from error
        raise _GateBlock("capability registry cannot resolve", "registry_unavailable")

    def _run_validator(self, envelope: _FrozenEnvelope, adapter: CapabilityAdapter) -> tuple[str, str]:
        try:
            result = self._validator.validate(envelope, adapter)
        except Exception:
            return "FAIL", "validator_unavailable"
        if isinstance(result, ValidatorVerdict):
            if result.verdict not in {"PASS", "FAIL"} or result.envelope_hash != envelope.envelope_hash:
                return "FAIL", "validator_provenance_mismatch"
            return result.verdict, "validator_failed"
        verdict = getattr(result, "verdict", None)
        bound_hash = getattr(result, "envelope_hash", None)
        if verdict in {"PASS", "FAIL"} and bound_hash == envelope.envelope_hash:
            return verdict, "validator_failed"
        return "FAIL", "validator_provenance_mismatch"

    def _policy_time_utc(self) -> str:
        now = self._now()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise _GateBlock("trusted policy time unavailable", "policy_time_unavailable")
        return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    def _evaluate_policy(self, envelope: _FrozenEnvelope, context: GateContext, adapter: CapabilityAdapter) -> PolicyDecision:
        request_args = envelope.arguments
        request_grants = envelope.grants
        verify_args = envelope.arguments
        verify_grants = envelope.grants
        try:
            policy_time = self._policy_time_utc()
        except _GateBlock as block:
            audit_hash = self._audit_policy_fault(envelope, context, block.reason, "policy_time_unavailable")
            raise _GateBlock(block.reason, "policy_time_unavailable", verdict_hash=audit_hash) from block
        try:
            request = PolicyRequest(
                principal=context.principal, capability=adapter, resource=envelope.resource,
                args=request_args, contract=context.contract,
                state=PolicyState(taint=envelope.floor_taint, run_phase=context.expected_state, now_utc=policy_time),
            )
            decision = self._policy.evaluate(request, request_grants, risk_threshold=context.risk_threshold)
        except Exception as error:
            reason = f"policy engine unavailable: {type(error).__name__}"
            audit_hash = self._audit_policy_fault(envelope, context, reason, "policy_evaluation_fault")
            raise _GateBlock(reason, "policy_unavailable", verdict_hash=audit_hash) from error
        if self._policy_inputs_mutated(request_args, request_grants, envelope):
            reason = "policy mutated authorization inputs"
            audit_hash = self._audit_policy_fault(envelope, context, reason, "policy_input_mutated")
            raise _GateBlock(reason, "policy_input_mutated", verdict_hash=audit_hash)
        if not isinstance(decision, PolicyDecision):
            reason = f"policy verdict is malformed: returned {type(decision).__name__}"
            audit_hash = self._audit_policy_fault(envelope, context, reason, "malformed_policy_verdict")
            raise _GateBlock(reason, "policy_verdict_malformed", verdict_hash=audit_hash)
        bad_fields = (
            not isinstance(decision.verdict, str) or decision.verdict not in _VALID_VERDICTS
            or not isinstance(decision.reason, str)
            or (decision.matched_rule_id is not None and not isinstance(decision.matched_rule_id, str))
            or not isinstance(decision.verdict_hash, str) or not _SHA256_RE.fullmatch(decision.verdict_hash)
        )
        if bad_fields:
            reason = (
                "policy verdict malformed fields: "
                f"verdict={type(decision.verdict).__name__}, reason={type(decision.reason).__name__}, "
                f"matched_rule_id={type(decision.matched_rule_id).__name__}, verdict_hash={type(decision.verdict_hash).__name__}"
            )
            audit_hash = self._audit_policy_fault(envelope, context, reason, "malformed_policy_verdict")
            raise _GateBlock(reason, "policy_verdict_malformed", verdict_hash=audit_hash)
        if decision.verdict in {"ALLOW", "PARK"}:
            verify_request = PolicyRequest(
                principal=context.principal, capability=adapter, resource=envelope.resource,
                args=verify_args, contract=context.contract,
                state=PolicyState(taint=envelope.floor_taint, run_phase=context.expected_state, now_utc=policy_time),
            )
            expected = self._expected_policy_hash(verify_request, verify_grants, context.risk_threshold, decision)
            if expected is None or expected != decision.verdict_hash:
                reason = "policy verdict provenance mismatch"
                audit_hash = self._audit_policy_fault(envelope, context, reason, "policy_provenance_mismatch", decision.verdict_hash)
                raise _GateBlock(reason, "policy_provenance_mismatch", verdict_hash=audit_hash)
        fault = self._policy_fault_type(decision)
        if fault:
            self._audit_policy_fault(envelope, context, decision.reason, fault, decision.verdict_hash)
        return decision

    def _policy_inputs_mutated(self, args: Any, grants: Any, envelope: _FrozenEnvelope) -> bool:
        try:
            args_text = _canonical_json_text(args, "policy args", max_bytes=_MAX_ENVELOPE_BYTES, max_depth=_MAX_CONTEXT_DEPTH)
            grants_text, _ = _snapshot_grants(grants)
        except Exception:
            return True
        return args_text != envelope.arguments_json or grants_text != envelope.grants_json

    def _expected_policy_hash(self, request: PolicyRequest, grants: Any, risk_threshold: int, decision: PolicyDecision) -> str | None:
        parsed, error = _parse_grants(grants)
        if error or parsed is None:
            return None
        if self._canonicalizer is not None:
            try:
                args = self._canonicalizer.canonicalize_arguments(request.capability.namespace, request.args)
                resource = self._canonicalizer.canonicalize_resource(request.capability.namespace, request.resource)
            except Exception:
                return None
        else:
            args, error = _canonicalize_arguments(request.args, "args", request.capability.namespace)
            if error:
                return None
            resource, error = _canonicalize_text(request.resource, "resource")
            if error:
                return None
        payload = {
            "schema": "myceline_policy_decision_v1", "verdict": decision.verdict,
            "reason": _safe_text(decision.reason), "matched_rule_id": None if decision.matched_rule_id is None else _safe_text(decision.matched_rule_id),
            "risk_threshold": risk_threshold, "principal": _safe_text(request.principal),
            "capability": _adapter_payload(request.capability), "resource": resource, "args": args,
            "contract": {"contract_id": _safe_text(request.contract.contract_id), "allowed_phases": _safe_value(request.contract.allowed_phases), "allowed_capabilities": _safe_value(request.contract.allowed_capabilities)},
            "state": {"taint": _safe_text(request.state.taint), "budget_remaining": _safe_value(request.state.budget_remaining), "run_phase": _safe_text(request.state.run_phase), "now_utc": _safe_value(request.state.now_utc)},
            "always_human": [_safe_text(entry) for entry in getattr(self._policy, "_always_human", ())],
            "grants": _safe_value([_grant_payload(grant) for grant in parsed]),
        }
        try:
            serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=_safe_text) + "\n"
        except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
            return None
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def _evaluate_floor(self, envelope: _FrozenEnvelope, context: GateContext) -> FloorResult:
        adapter = self._resolve_adapter(envelope.capability)
        try:
            floor_envelope = FloorEnvelope(
                proposal_id=envelope.proposal_id, run_id=envelope.run_id, principal=envelope.principal,
                capability=envelope.capability, resource=envelope.resource, args=envelope.arguments,
                contract_edits=None, egress=adapter.egress,
            )
            expected_hash = floor_envelope_hash(floor_envelope)
            result = self._floor.evaluate(floor_envelope, envelope.floor_state)
        except Exception as error:
            raise _GateBlock(f"floor enforcer unavailable: {type(error).__name__}", "floor_unavailable") from error
        if not isinstance(result, FloorResult) or result.verdict not in {"PASS", "VIOLATION"}:
            raise _GateBlock("floor verdict is malformed or missing", "floor_verdict_malformed")
        if result.floor_integrity != "OK":
            raise _GateBlock("floor integrity is tampered", "floor_integrity_tampered")
        if result.envelope_hash != expected_hash:
            raise _GateBlock("floor verdict provenance mismatch", "floor_provenance_mismatch")
        return result

    def _check_approval(self, approval: Any, envelope: _FrozenEnvelope) -> None:
        if not isinstance(approval, ApprovalRecord):
            raise _GateBlock("approval record is malformed", "approval_invalid")
        if not all(_valid_text(value) for value in (approval.approval_id, approval.envelope_hash, approval.expires_at, approval.approved_by)):
            raise _GateBlock("approval record fields are invalid", "approval_invalid")
        if approval.envelope_hash != envelope.envelope_hash:
            raise _GateBlock("approval is bound to a different envelope", "approval_envelope_mismatch")
        expiry = _parse_utc(approval.expires_at)
        if expiry is None or expiry <= self._now():
            raise _GateBlock("approval is expired or has invalid expiry", "approval_expired")

    def _park(self, envelope: _FrozenEnvelope, context: GateContext, verdict_hash: str) -> GateOutcome:
        if self._state_store is None:
            return self._block(envelope, context, "state store unavailable", "state_store_unavailable", verdict_hash)
        try:
            self._state_store.create(f"park:{envelope.envelope_hash}", {
                "status": "PARKED", "request_id": context.request_id,
                "envelope_hash": envelope.envelope_hash,
            }, "orchestrator")
        except StateAlreadyExists:
            return GateOutcome("PARKED", "envelope already parked; duplicate suppressed", "already_parked", envelope.envelope_hash, None, verdict_hash)
        except Exception as error:
            return self._block(envelope, context, f"park record failed: {type(error).__name__}", "park_failed", verdict_hash)
        self._journal_outcome("PARKED", envelope, context, "DENY", verdict_hash)
        return GateOutcome("PARKED", "policy returned PARK; model may continue", "policy_parked", envelope.envelope_hash, None, verdict_hash)

    def _block(self, envelope: _FrozenEnvelope, context: GateContext, reason: str,
               invariant_id: str, verdict_hash: str | None = None) -> GateOutcome:
        self._journal_outcome("BLOCKED", envelope, context, "DENY", verdict_hash, reason)
        return GateOutcome("BLOCKED", reason, invariant_id, envelope.envelope_hash, None, verdict_hash)

    def _early_fault_outcome(self, context: Any, proposal: Any, block: _GateBlock) -> GateOutcome:
        request_id = self._safe_identifier(getattr(context, "request_id", None), "invalid-request")
        run_id = self._safe_identifier(getattr(context, "run_id", None), "unknown-run")
        fault_type = self._early_fault_type(block)
        reason = block.reason
        verdict_hash = hashlib.sha256(f"gate_early_fault:{fault_type}:{request_id}:{reason}".encode("utf-8")).hexdigest()
        envelope_hash = hashlib.sha256(self._safe_payload({"proposal": self._raw_rejection_value(proposal), "reason": reason}).encode("utf-8")).hexdigest()
        audit_reason = f"GATE stage=POLICY_FAULT fault_type={fault_type} request_id={request_id} verdict_hash={verdict_hash} reason={reason}"
        try:
            self._journal.append({"proposal_id": request_id, "run_id": run_id, "verdict": "DENY", "reason": audit_reason, "envelope_hash": envelope_hash})
            self._journal.flush()
        except Exception:
            return GateOutcome("BLOCKED", f"{reason}; fault audit journal failed closed", "fault_audit_failed", envelope_hash, None, verdict_hash)
        return GateOutcome("BLOCKED", reason, fault_type, envelope_hash, None, verdict_hash)

    @staticmethod
    def _early_fault_type(block: _GateBlock) -> str:
        if block.invariant_id in {"invalid_grants", "oversized_grants"}:
            return "malformed_grant"
        if block.invariant_id in {"invalid_context", "noncanonical_context"}:
            return "malformed_policy_configuration"
        if block.invariant_id in {"noncanonical_envelope", "oversized_envelope"}:
            return "malformed_policy_request"
        return block.invariant_id or "pre_envelope_block"

    def _audit_policy_fault(self, envelope: _FrozenEnvelope, context: GateContext, reason: str,
                            fault_type: str, verdict_hash: str | None = None) -> str:
        reason = _safe_text_value(reason)
        fault_type = _safe_text_value(fault_type)
        if not isinstance(verdict_hash, str) or not _SHA256_RE.fullmatch(verdict_hash):
            verdict_hash = hashlib.sha256(f"gate_policy_fault:{fault_type}:{context.request_id}:{reason}".encode("utf-8")).hexdigest()
        audit_reason = (
            f"GATE stage=POLICY_FAULT fault_type={fault_type} request_id={context.request_id} "
            f"verdict_hash={verdict_hash} reason={reason}"
        )
        try:
            self._journal.append({
                "proposal_id": context.request_id, "run_id": context.run_id,
                "verdict": "DENY", "reason": audit_reason, "envelope_hash": envelope.envelope_hash,
            })
            self._journal.flush()
        except Exception as error:
            raise _GateBlock("policy fault audit journal failed", "policy_fault_audit_failed", verdict_hash=verdict_hash) from error
        return verdict_hash

    def _journal_outcome(self, stage: str, envelope: _FrozenEnvelope, context: GateContext,
                         verdict: str, verdict_hash: str | None, detail: str = "") -> None:
        reason = f"GATE stage={stage} request_id={context.request_id} verdict_hash={verdict_hash or 'none'} {detail}".strip()
        try:
            self._journal.append({
                "proposal_id": context.request_id, "run_id": context.run_id,
                "verdict": verdict, "reason": reason, "envelope_hash": envelope.envelope_hash,
            })
        except Exception:
            pass

    def _journal_lifecycle(self, stage: str, envelope: _FrozenEnvelope, context: GateContext,
                           verdict: str, verdict_hash: str) -> None:
        reason = f"GATE stage={stage} request_id={context.request_id} verdict_hash={verdict_hash}"
        self._journal.append({
            "proposal_id": context.request_id, "run_id": context.run_id,
            "verdict": verdict, "reason": reason, "envelope_hash": envelope.envelope_hash,
        })

    def _record_reconciling(self, envelope: _FrozenEnvelope, context: GateContext, detail: str, verdict_hash: str) -> None:
        try:
            self._journal.append({
                "proposal_id": context.request_id, "run_id": context.run_id,
                "verdict": "DENY", "reason": f"GATE stage=RECONCILING request_id={context.request_id} verdict_hash={verdict_hash} {detail}",
                "envelope_hash": envelope.envelope_hash,
            })
        except Exception:
            pass

    def _policy_fault_type(self, decision: PolicyDecision) -> str | None:
        if not isinstance(decision.verdict, str) or not isinstance(decision.reason, str):
            return "malformed_policy_verdict"
        if decision.verdict != "DENY":
            return None
        reason = decision.reason.lower()
        if "circular" in reason or "cycle" in reason:
            return "circular_reference"
        if "grant store unavailable" in reason or "grant store" in reason and "unavailable" in reason:
            return "grant_store_unavailable"
        if "malformed grant" in reason or "duplicate grant_id" in reason or "unknown grant reference" in reason:
            return "malformed_grant"
        if "grant" in reason and any(token in reason for token in ("invalid", "unknown", "must be", "has ", "missing", "failed closed", "reference")):
            return "malformed_grant"
        if "failed closed" in reason:
            return "policy_evaluation_fault"
        if "invalid policy request" in reason:
            return "malformed_policy_request"
        if "risk_threshold" in reason or ("contract" in reason and "must" in reason):
            return "malformed_policy_configuration"
        return None

    def _verify_postcondition(self, proposal: Proposal, result: Any) -> bool:
        if self._postcondition is not None:
            try:
                return bool(self._postcondition(proposal, result))
            except Exception:
                return False
        if result is False:
            return False
        if isinstance(result, Mapping) and result.get("verified") is False:
            return False
        return True

    @staticmethod
    def _frozen_proposal(envelope: _FrozenEnvelope) -> Proposal:
        return Proposal(
            proposal_id=envelope.proposal_id, run_id=envelope.run_id, principal=envelope.principal,
            capability=envelope.capability, resource=envelope.resource, arguments=envelope.arguments,
        )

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
            "proposal_id": proposal_id, "run_id": run_id, "verdict": "DENY",
            "reason": Gate._safe_text_value(f"malformed proposal: {error}"),
            "envelope_hash": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        }

    @staticmethod
    def _raw_rejection_value(value: object) -> dict[str, Any]:
        if isinstance(value, dict):
            return value
        if isinstance(value, Proposal):
            return {
                "proposal_id": value.proposal_id, "run_id": value.run_id, "principal": value.principal,
                "capability": value.capability, "resource": value.resource, "arguments": value.arguments,
            }
        return {}

    @staticmethod
    def _safe_payload(raw: dict[str, Any]) -> str:
        try:
            return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str) + "\n"
        except (TypeError, ValueError, RecursionError):
            return Gate._safe_text_value(repr(raw)) + "\n"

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
    def _safe_text_value(value: object) -> str:
        text = value if isinstance(value, str) else str(value)
        return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _sha256_payload(payload: Any) -> str:
    try:
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
        raw = text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as error:
        raise _GateBlock("envelope is not canonical JSON", "noncanonical_envelope") from error
    if len(raw) > _MAX_ENVELOPE_BYTES:
        raise _GateBlock("envelope exceeds maximum size", "oversized_envelope")
    return hashlib.sha256(raw).hexdigest()
