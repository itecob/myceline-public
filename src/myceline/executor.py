"""Phase 3.2 Executor framework, wire validation, evidence finality, and Gate verifier."""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from .broker import (
    AdapterRegistration,
    AuthorizedRequest,
    Broker,
    BrokerResult,
    CredentialAccess,
    FrozenAuthorizedEnvelope,
)
from .canonical import (
    CANONICALIZATION_PROFILE_ID,
    ENVELOPE_SCHEMA_VERSION,
    CapabilityCanonicalizer,
    CanonicalizationError,
    canonical_json_bytes,
    payload_digest,
    result_digest,
    scope_sha256,
)
from .evidence_store import EvidenceNotFound, EvidenceRecord, EvidenceStore, Provenance
from .inventories import (
    InventoryViolation,
    ProtectedResourceInventory,
    SecretOutputScanner,
    SecretResourceInventory,
)
from .registry import CapabilityRegistry

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_RESULT_KEYS = {
    "status", "reason_code", "verified", "effect_key", "capability",
    "payload", "payload_taint", "evidence_id", "payload_evidence_id",
}
_STATUSES = {"SUCCEEDED", "FAILED", "DENIED", "UNRESOLVED"}
_TAINTS = {"trusted", "untrusted"}
_MAX_RESULT_BYTES = 65_536
_MIN_RESULT_BYTES = 512
_MAX_DEPTH = 16
_ZERO_KEY = "0" * 64


class ExecutorError(ValueError):
    """Executor configuration or contract violation."""


def _utc_now(clock: Callable[[], datetime] | None = None) -> str:
    value = clock() if clock is not None else datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ExecutorError("trusted clock returned an invalid datetime")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _valid_utf8(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _json_native(value: Any, depth: int = 0, active: set[int] | None = None) -> bool:
    if depth > 64:
        return False
    if value is None or isinstance(value, (bool, int)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return _valid_utf8(value)
    if isinstance(value, (list, tuple, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            return False
        active.add(id(value))
        try:
            if isinstance(value, Mapping):
                for key, item in value.items():
                    if not isinstance(key, str) or not key or not _valid_utf8(key):
                        return False
                    if not _json_native(item, depth + 1, active):
                        return False
            else:
                for item in value:
                    if not _json_native(item, depth + 1, active):
                        return False
            return True
        finally:
            active.remove(id(value))
    return False


def _depth_ok(value: Any, depth: int = 0) -> bool:
    if depth > _MAX_DEPTH:
        return False
    if isinstance(value, Mapping):
        return all(_depth_ok(item, depth + 1) for item in value.values())
    if isinstance(value, (list, tuple)):
        return all(_depth_ok(item, depth + 1) for item in value)
    return True


def _canonical_size(value: Any) -> int:
    try:
        return len(canonical_json_bytes(value))
    except Exception:
        return _MAX_RESULT_BYTES + 1


def make_wire_result(
    status: str,
    reason_code: str,
    verified: bool,
    effect_key: str,
    capability: str,
    *,
    payload: Any = None,
    payload_taint: str = "untrusted",
    evidence_id: str | None = None,
    payload_evidence_id: str | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "reason_code": reason_code,
        "verified": verified,
        "effect_key": effect_key,
        "capability": capability,
        "payload": {} if payload is None else payload,
        "payload_taint": payload_taint,
        "evidence_id": evidence_id,
        "payload_evidence_id": payload_evidence_id,
    }


def validate_wire_result(
    value: Any,
    *,
    expected_effect_key: str,
    expected_capability: str,
    phase: str = "final",
    max_result_bytes: int = _MAX_RESULT_BYTES,
    secret_scanner: SecretOutputScanner | None = None,
    pre_invocation: bool = False,
) -> tuple[bool, str | None]:
    if type(value) is not dict or set(value) != _RESULT_KEYS:
        return False, "result_invalid"
    status = value["status"]
    reason_code = value["reason_code"]
    verified = value["verified"]
    if not isinstance(status, str) or status not in _STATUSES:
        return False, "result_invalid"
    if not isinstance(reason_code, str) or _REASON_RE.fullmatch(reason_code) is None:
        return False, "result_invalid"
    if not isinstance(verified, bool):
        return False, "result_invalid"
    if status == "SUCCEEDED" and verified is not True:
        return False, "result_invalid"
    if status != "SUCCEEDED" and verified is not False:
        return False, "result_invalid"
    if value["effect_key"] != expected_effect_key or _SHA256_RE.fullmatch(str(value["effect_key"])) is None:
        return False, "result_invalid"
    if value["capability"] != expected_capability:
        return False, "result_invalid"
    if not isinstance(value["payload_taint"], str) or value["payload_taint"] not in _TAINTS:
        return False, "result_invalid"
    if not _json_native(value["payload"]):
        return False, "result_invalid"
    if not _depth_ok(value):
        return False, "result_invalid"
    try:
        canonical_json_bytes(value)
    except Exception:
        return False, "result_invalid"
    if secret_scanner is not None and secret_scanner.contains_secret(value):
        return False, "secret_output_rejected"
    if _canonical_size(value) > min(max_result_bytes, _MAX_RESULT_BYTES):
        return False, "result_too_large"
    evidence_id = value["evidence_id"]
    payload_evidence_id = value["payload_evidence_id"]
    if evidence_id is not None and (not isinstance(evidence_id, str) or not evidence_id):
        return False, "result_invalid"
    if payload_evidence_id is not None and (not isinstance(payload_evidence_id, str) or not payload_evidence_id):
        return False, "result_invalid"
    if (evidence_id is None) != (payload_evidence_id is None):
        return False, "result_invalid"
    if phase == "adapter":
        if evidence_id is not None or payload_evidence_id is not None:
            return False, "result_invalid"
        return True, None
    if status == "SUCCEEDED":
        if evidence_id is None or payload_evidence_id is None:
            return False, "result_invalid"
        return True, None
    if evidence_id is not None or payload_evidence_id is not None:
        # Post-invocation non-success results may carry linked evidence, but null is only legal for the two
        # explicitly permitted UNRESOLVED shapes or a pre-invocation failure.
        return True, None
    if pre_invocation:
        return True, None
    if status == "UNRESOLVED" and reason_code in {"evidence_unavailable", "secret_output_rejected"}:
        return True, None
    return False, "result_invalid"


@dataclass(frozen=True)
class ExecutionRequest:
    proposal_id: str
    run_id: str
    principal: str
    capability: str
    resource: str
    destination: str | None
    arguments_json: str
    envelope_hash: str
    effect_key: str
    authorization_id: str
    policy_version: str
    canonicalization_profile: str
    schema_version: str

    @property
    def arguments(self) -> dict[str, Any]:
        return json.loads(self.arguments_json)


@dataclass(frozen=True)
class AdapterBinding:
    capability: str
    adapter_id: str
    implementation: Callable[[ExecutionRequest, CredentialAccess | None], dict[str, Any]]
    requires_credential: bool
    egress: bool
    enabled: bool
    timeout_seconds: int
    max_result_bytes: int
    idempotency_mode: str
    payload_taint_default: str
    protected_inventory: ProtectedResourceInventory
    secret_resource_inventory: SecretResourceInventory
    canonicalization_profile: str | None = None
    schema_version: str | None = None
    metadata: Mapping[str, Any] | None = None
    executable_policy: Any = None
    endpoint_policy: Any = None


@dataclass(frozen=True)
class FinalizationPlan:
    valid: bool
    reason_code: str
    wire_result: dict[str, Any] | None = None
    success: bool = False
    effect_key: str | None = None
    scope_sha256: str | None = None
    capability: str | None = None
    provisional_evidence_id: str | None = None
    payload_evidence_id: str | None = None
    result_sha256: str | None = None
    result_bytes: int | None = None
    payload_taint: str | None = None
    adapter_id: str | None = None


class ExecutorAdapterRegistry:
    """Frozen exact-match AdapterBinding registry validated against the CapabilityRegistry."""

    def __init__(
        self,
        bindings: Iterable[AdapterBinding],
        capability_registry: CapabilityRegistry,
        canonicalizer: CapabilityCanonicalizer,
        protected_inventory: ProtectedResourceInventory,
        secret_resource_inventory: SecretResourceInventory,
    ) -> None:
        if not isinstance(capability_registry, CapabilityRegistry):
            raise ExecutorError("capability_registry must be CapabilityRegistry")
        if not isinstance(canonicalizer, CapabilityCanonicalizer):
            raise ExecutorError("canonicalizer must be CapabilityCanonicalizer")
        if not isinstance(protected_inventory, ProtectedResourceInventory):
            raise ExecutorError("protected_inventory must be ProtectedResourceInventory")
        if not isinstance(secret_resource_inventory, SecretResourceInventory):
            raise ExecutorError("secret_resource_inventory must be SecretResourceInventory")
        loaded: dict[str, AdapterBinding] = {}
        seen_ids: set[str] = set()
        for binding in bindings:
            if not isinstance(binding, AdapterBinding):
                raise ExecutorError("binding must be AdapterBinding")
            if not _valid_utf8(binding.capability) or not _valid_utf8(binding.adapter_id):
                raise ExecutorError("binding capability and adapter_id must be non-empty UTF-8")
            if binding.capability in loaded or binding.adapter_id in seen_ids:
                raise ExecutorError("duplicate capability or adapter_id binding")
            try:
                metadata = capability_registry.resolve(binding.capability)
            except Exception as error:
                raise ExecutorError("binding capability is not registered") from error
            if binding.egress is not metadata.egress:
                raise ExecutorError("binding egress mismatch with capability registry")
            if not callable(binding.implementation):
                raise ExecutorError("binding implementation must be callable")
            if not isinstance(binding.requires_credential, bool) or not isinstance(binding.enabled, bool):
                raise ExecutorError("binding flags must be boolean")
            if isinstance(binding.timeout_seconds, bool) or not isinstance(binding.timeout_seconds, int) or not 1 <= binding.timeout_seconds <= 300:
                raise ExecutorError("binding timeout_seconds must be 1..300")
            if isinstance(binding.max_result_bytes, bool) or not isinstance(binding.max_result_bytes, int) or not _MIN_RESULT_BYTES <= binding.max_result_bytes <= _MAX_RESULT_BYTES:
                raise ExecutorError("binding max_result_bytes must be 512..65536")
            if binding.idempotency_mode not in {"natural", "effect_key_required"}:
                raise ExecutorError("binding idempotency_mode is invalid")
            if binding.payload_taint_default not in _TAINTS:
                raise ExecutorError("binding payload_taint_default is invalid")
            if binding.protected_inventory is not protected_inventory or binding.secret_resource_inventory is not secret_resource_inventory:
                raise ExecutorError("binding inventory reference mismatch")
            if binding.canonicalization_profile is not None and binding.canonicalization_profile != canonicalizer.profile_id:
                raise ExecutorError("binding canonicalization profile mismatch")
            if binding.schema_version is not None and binding.schema_version != canonicalizer.schema_version:
                raise ExecutorError("binding schema version mismatch")
            loaded[binding.capability] = binding
            seen_ids.add(binding.adapter_id)
        self._bindings = MappingProxyType(loaded)

    def for_capability(self, capability: str) -> AdapterBinding | None:
        return self._bindings.get(capability)

    @property
    def bindings(self) -> Mapping[str, AdapterBinding]:
        return self._bindings


def _scope_projection_from_envelope(envelope: FrozenAuthorizedEnvelope) -> dict[str, Any]:
    return {
        "authorization_id": envelope.authorization_id,
        "run_id": envelope.run_id,
        "principal": envelope.principal,
        "policy_version": envelope.policy_version,
        "capability": envelope.capability,
        "resource": envelope.resource,
        "destination": envelope.destination,
        "canonicalization_profile": envelope.canonicalization_profile,
        "schema_version": envelope.schema_version,
        "envelope_hash": envelope.envelope_hash,
    }


def _scope_projection_from_request(request: AuthorizedRequest) -> dict[str, Any]:
    return {
        "authorization_id": request.authorization_id,
        "run_id": request.run_id,
        "principal": request.principal,
        "policy_version": request.policy_version,
        "capability": request.capability,
        "resource": request.resource,
        "destination": request.destination,
        "canonicalization_profile": request.canonicalization_profile,
        "schema_version": request.schema_version,
        "envelope_hash": request.envelope_hash,
    }


def _record_matches(
    record: EvidenceRecord,
    *,
    claim_key: str,
    writer_principal: str,
    taint: str,
    source_actor: str,
    source_mechanism: str | None = None,
) -> bool:
    if record.claim_key != claim_key or record.writer_principal != writer_principal or record.taint != taint:
        return False
    if record.source.actor != source_actor:
        return False
    if source_mechanism is not None and record.source.mechanism != source_mechanism:
        return False
    return True


def _resolve_execution_records(
    effect_key: str,
    evidence_store: EvidenceStore,
    *,
    expected_scope_sha256: str | None = None,
    expected_capability: str | None = None,
    wire_result: dict[str, Any] | None = None,
    require_seal: bool = True,
) -> tuple[bool, str | None, dict[str, Any] | None]:
    if not isinstance(effect_key, str) or _SHA256_RE.fullmatch(effect_key) is None:
        return False, "result_invalid", None
    seal: EvidenceRecord | None = None
    seal_claim: dict[str, Any] | None = None
    if require_seal:
        try:
            seals = evidence_store.list_for_claim(f"execution_final:{effect_key}")
        except Exception:
            return False, "evidence_unavailable", None
        if len(seals) != 1:
            return False, "final_receipt_unavailable", None
        seal = seals[0]
        if not _record_matches(seal, claim_key=f"execution_final:{effect_key}", writer_principal="broker", taint="trusted", source_actor="broker", source_mechanism="broker_finalize"):
            return False, "final_receipt_invalid", None
        seal_claim = seal.claim
        required_seal = {
            "effect_key", "scope_sha256", "capability", "provisional_evidence_id", "payload_evidence_id",
            "result_sha256", "result_bytes", "payload_taint", "status", "verified", "completion_ref",
        }
        if not required_seal.issubset(seal_claim):
            return False, "final_receipt_invalid", None
        if seal_claim.get("effect_key") != effect_key or seal_claim.get("status") != "SUCCEEDED" or seal_claim.get("verified") is not True:
            return False, "final_receipt_invalid", None
        if not isinstance(seal_claim.get("completion_ref"), str) or not seal_claim["completion_ref"]:
            return False, "final_receipt_invalid", None
        if expected_scope_sha256 is not None and seal_claim.get("scope_sha256") != expected_scope_sha256:
            return False, "scope_mismatch", None
        if expected_capability is not None and seal_claim.get("capability") != expected_capability:
            return False, "capability_mismatch", None
        provisional_id = seal_claim.get("provisional_evidence_id")
        payload_id = seal_claim.get("payload_evidence_id")
        payload_taint = seal_claim.get("payload_taint")
        expected_result_hash = seal_claim.get("result_sha256")
        expected_result_bytes = seal_claim.get("result_bytes")
        bound_scope = seal_claim.get("scope_sha256")
        bound_capability = seal_claim.get("capability")
    else:
        if wire_result is None or not isinstance(wire_result, dict):
            return False, "result_invalid", None
        provisional_id = wire_result.get("evidence_id")
        payload_id = wire_result.get("payload_evidence_id")
        payload_taint = wire_result.get("payload_taint")
        expected_result_hash = None
        expected_result_bytes = None
        bound_scope = expected_scope_sha256
        bound_capability = expected_capability
    if not isinstance(provisional_id, str) or not isinstance(payload_id, str):
        return False, "result_invalid", None
    if payload_taint not in _TAINTS:
        return False, "result_invalid", None
    try:
        provisional = evidence_store.get(provisional_id)
        payload = evidence_store.get(payload_id)
    except EvidenceNotFound:
        return False, "evidence_unavailable", None
    except Exception:
        return False, "evidence_unavailable", None
    if not _record_matches(provisional, claim_key=f"execution_provisional:{effect_key}", writer_principal="executor", taint="trusted", source_actor="executor"):
        return False, "provisional_receipt_invalid", None
    if not _record_matches(payload, claim_key=f"execution_payload:{effect_key}", writer_principal="executor", taint=payload_taint, source_actor="executor"):
        return False, "payload_lineage_invalid", None
    pc = provisional.claim
    plc = payload.claim
    for key in ("effect_key", "scope_sha256", "capability", "status", "reason_code", "verified", "payload_taint", "result_sha256", "result_bytes", "payload_evidence_id"):
        if key not in pc:
            return False, "provisional_receipt_invalid", None
    for key in ("effect_key", "capability", "payload_sha256", "payload_bytes", "payload_taint", "scope_sha256"):
        if key not in plc:
            return False, "payload_lineage_invalid", None
    if (pc["effect_key"] != effect_key or pc["status"] != "SUCCEEDED" or pc["verified"] is not True
            or pc["payload_taint"] != payload_taint or pc["payload_evidence_id"] != payload_id):
        return False, "provisional_receipt_invalid", None
    if (plc["effect_key"] != effect_key or plc["payload_taint"] != payload_taint
            or plc["scope_sha256"] != pc["scope_sha256"] or plc["capability"] != pc["capability"]):
        return False, "payload_lineage_invalid", None
    if bound_scope is not None and (pc["scope_sha256"] != bound_scope or plc["scope_sha256"] != bound_scope):
        return False, "scope_mismatch", None
    if bound_capability is not None and (pc["capability"] != bound_capability or plc["capability"] != bound_capability):
        return False, "capability_mismatch", None
    if seal_claim is not None:
        if (pc["scope_sha256"] != seal_claim["scope_sha256"] or pc["capability"] != seal_claim["capability"]
                or pc["result_sha256"] != seal_claim["result_sha256"] or pc["result_bytes"] != seal_claim["result_bytes"]
                or seal_claim["payload_evidence_id"] != payload_id):
            return False, "provisional_receipt_invalid", None
    records: dict[str, Any] = {"seal": seal, "provisional": provisional, "payload": payload}
    if wire_result is not None:
        ok, reason = validate_wire_result(
            wire_result, expected_effect_key=effect_key,
            expected_capability=bound_capability or pc["capability"], phase="final",
            max_result_bytes=_MAX_RESULT_BYTES,
        )
        if not ok:
            return False, reason, None
        if wire_result["status"] != "SUCCEEDED" or wire_result["verified"] is not True:
            return False, "result_invalid", None
        if wire_result["evidence_id"] != provisional_id or wire_result["payload_evidence_id"] != payload_id:
            return False, "result_invalid", None
        if wire_result["payload_taint"] != payload_taint or wire_result["capability"] != pc["capability"]:
            return False, "result_invalid", None
        try:
            computed_payload_hash, computed_payload_bytes = payload_digest(wire_result["payload"])
            computed_result_hash, computed_result_bytes = result_digest(wire_result)
        except Exception:
            return False, "result_invalid", None
        if (plc["payload_sha256"] != computed_payload_hash or plc["payload_bytes"] != computed_payload_bytes):
            return False, "payload_lineage_invalid", None
        if (pc["result_sha256"] != computed_result_hash or pc["result_bytes"] != computed_result_bytes):
            return False, "result_invalid", None
        if seal_claim is not None and (seal_claim["result_sha256"] != computed_result_hash or seal_claim["result_bytes"] != computed_result_bytes):
            return False, "result_invalid", None
    return True, None, records

def final_execution_receipt(effect_key: str, evidence_store: EvidenceStore) -> EvidenceRecord | None:
    ok, _reason, records = _resolve_execution_records(effect_key, evidence_store)
    return records["seal"] if ok and records is not None else None


def verify_brokered_result(
    envelope: FrozenAuthorizedEnvelope,
    broker_result: BrokerResult,
    evidence_store: EvidenceStore,
    *,
    canonicalizer: CapabilityCanonicalizer | None = None,
    secret_scanner: SecretOutputScanner | None = None,
    max_result_bytes: int = _MAX_RESULT_BYTES,
) -> bool:
    try:
        if not isinstance(envelope, FrozenAuthorizedEnvelope) or not isinstance(broker_result, BrokerResult):
            return False
        if broker_result.status != "SUCCEEDED" or not isinstance(broker_result.payload, dict):
            return False
        if broker_result.authorization_id != envelope.authorization_id:
            return False
        wire = broker_result.payload
        if (canonicalizer is not None
                and (envelope.schema_version != canonicalizer.schema_version
                     or envelope.canonicalization_profile != canonicalizer.profile_id)):
            return False
        ok, _reason = validate_wire_result(
            wire, expected_effect_key=envelope.envelope_hash, expected_capability=envelope.capability,
            phase="final", max_result_bytes=min(max_result_bytes, _MAX_RESULT_BYTES),
            secret_scanner=secret_scanner,
        )
        if not ok:
            return False
        scope = scope_sha256(_scope_projection_from_envelope(envelope))
        ok, _reason, _records = _resolve_execution_records(
            envelope.envelope_hash, evidence_store, expected_scope_sha256=scope,
            expected_capability=envelope.capability, wire_result=wire,
        )
        return ok
    except Exception:
        return False


class Executor:
    """Fixed execution plane: exact binding, one adapter call, bounded wire result, linked evidence."""

    def __init__(
        self,
        *,
        evidence_store: EvidenceStore,
        bindings: ExecutorAdapterRegistry,
        canonicalizer: CapabilityCanonicalizer,
        protected_inventory: ProtectedResourceInventory,
        secret_resource_inventory: SecretResourceInventory,
        secret_scanner: SecretOutputScanner,
        clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(evidence_store, EvidenceStore):
            raise ExecutorError("evidence_store must be EvidenceStore")
        if not isinstance(bindings, ExecutorAdapterRegistry):
            raise ExecutorError("bindings must be ExecutorAdapterRegistry")
        if not isinstance(canonicalizer, CapabilityCanonicalizer):
            raise ExecutorError("canonicalizer must be CapabilityCanonicalizer")
        if not isinstance(protected_inventory, ProtectedResourceInventory):
            raise ExecutorError("protected_inventory must be ProtectedResourceInventory")
        if not isinstance(secret_resource_inventory, SecretResourceInventory):
            raise ExecutorError("secret_resource_inventory must be SecretResourceInventory")
        if not isinstance(secret_scanner, SecretOutputScanner):
            raise ExecutorError("secret_scanner must be SecretOutputScanner")
        self._evidence_store = evidence_store
        self._bindings = bindings
        self._canonicalizer = canonicalizer
        self._protected_inventory = protected_inventory
        self._secret_resource_inventory = secret_resource_inventory
        self._secret_scanner = secret_scanner
        self._clock = clock
        self._monotonic = monotonic_clock or time.monotonic
        self._pre_invocation_lock = threading.Lock()
        self._pre_invocation_results: set[int] = set()
        self._callbacks: dict[str, Callable[[AuthorizedRequest, CredentialAccess], dict[str, Any]]] = {}
        for capability in bindings.bindings:
            self._callbacks[capability] = self._make_callback(capability)
        self._broker: Broker | None = None

    def _make_callback(self, capability: str) -> Callable[[AuthorizedRequest, CredentialAccess], dict[str, Any]]:
        def callback(request: AuthorizedRequest, access: CredentialAccess) -> dict[str, Any]:
            return self._execute(capability, request, access)
        return callback

    def callback_for(self, capability: str) -> Callable[[AuthorizedRequest, CredentialAccess], dict[str, Any]] | None:
        return self._callbacks.get(capability)

    def _pre_invocation_result(self, status: str, reason_code: str, effect_key: str, capability: str) -> dict[str, Any]:
        result = make_wire_result(status, reason_code, False, effect_key, capability)
        with self._pre_invocation_lock:
            self._pre_invocation_results.add(id(result))
        return result

    def _consume_pre_invocation(self, result: Any) -> bool:
        with self._pre_invocation_lock:
            if id(result) in self._pre_invocation_results:
                self._pre_invocation_results.discard(id(result))
                return True
        return False

    def attach_broker(self, broker: Broker) -> None:
        if not isinstance(broker, Broker):
            raise ExecutorError("broker must be a Broker")
        for capability, binding in self._bindings.bindings.items():
            registration = broker.adapter_registry.for_capability(capability)
            if (registration is None or registration.adapter_id != binding.adapter_id
                    or registration.capability != capability or registration.callback is not self._callbacks[capability]
                    or registration.egress is not binding.egress):
                raise ExecutorError("Broker adapter registration does not match Executor binding")
        broker.configure_execution(
            evidence_store=self._evidence_store, secret_scanner=self._secret_scanner,
            canonicalizer=self._canonicalizer, validator=self._validate_for_broker,
            verifier=self.verify_brokered_result,
        )
        self._broker = broker

    def verify_brokered_result(self, envelope: FrozenAuthorizedEnvelope, broker_result: BrokerResult) -> bool:
        return verify_brokered_result(
            envelope, broker_result, self._evidence_store, canonicalizer=self._canonicalizer,
            secret_scanner=self._secret_scanner,
        )

    def _validate_request(self, request: Any, capability: str) -> tuple[bool, str | None]:
        if not isinstance(request, AuthorizedRequest):
            return False, "invalid_request"
        if not all(_valid_utf8(value) for value in (request.proposal_id, request.run_id, request.principal, request.capability, request.resource, request.authorization_id, request.policy_version)):
            return False, "invalid_request"
        if request.capability != capability or _SHA256_RE.fullmatch(request.envelope_hash) is None:
            return False, "invalid_request"
        if request.destination is not None and not _valid_utf8(request.destination):
            return False, "invalid_request"
        if request.canonicalization_profile != self._canonicalizer.profile_id or request.schema_version != self._canonicalizer.schema_version:
            return False, "invalid_request"
        try:
            arguments = json.loads(request.arguments_json)
        except Exception:
            return False, "invalid_request"
        if not isinstance(arguments, dict):
            return False, "invalid_request"
        try:
            expected_json = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            if expected_json != request.arguments_json:
                return False, "invalid_request"
            canon_resource, canon_args = self._canonicalizer.canonicalize(request.capability, request.resource, arguments)
        except Exception:
            return False, "invalid_request"
        if canon_resource != request.resource or canon_args != arguments:
            return False, "invalid_request"
        return True, None

    def _execute(self, capability: str, request: Any, access: CredentialAccess) -> dict[str, Any]:
        ok, _reason = self._validate_request(request, capability)
        if not ok:
            return self._pre_invocation_result("DENIED", "invalid_request", _safe_effect_key(request), _safe_capability(request, capability))
        binding = self._bindings.for_capability(capability)
        if binding is None:
            return self._pre_invocation_result("DENIED", "capability_unavailable", request.envelope_hash, request.capability)
        if not binding.enabled:
            return self._pre_invocation_result("DENIED", "capability_disabled", request.envelope_hash, request.capability)
        if (binding.canonicalization_profile not in {None, self._canonicalizer.profile_id}
                or binding.schema_version not in {None, self._canonicalizer.schema_version}):
            return self._pre_invocation_result("DENIED", "binding_mismatch", request.envelope_hash, request.capability)
        if binding.requires_credential and access is None:
            return self._pre_invocation_result("DENIED", "precondition_failed", request.envelope_hash, request.capability)
        inventory_denial = self._inventory_denial(request)
        if inventory_denial is not None:
            return self._pre_invocation_result("DENIED", inventory_denial, request.envelope_hash, request.capability)
        execution_request = ExecutionRequest(
            proposal_id=request.proposal_id, run_id=request.run_id, principal=request.principal,
            capability=request.capability, resource=request.resource, destination=request.destination,
            arguments_json=request.arguments_json, envelope_hash=request.envelope_hash,
            effect_key=request.envelope_hash, authorization_id=request.authorization_id,
            policy_version=request.policy_version,
            canonicalization_profile=request.canonicalization_profile,
            schema_version=request.schema_version,
        )
        adapter_access = access if binding.requires_credential else None
        start = self._mono()
        try:
            raw_result = binding.implementation(execution_request, adapter_access)
        except Exception as error:
            elapsed = self._elapsed(start)
            try:
                error_text = str(error)
            except Exception:
                error_text = ""
            if self._secret_scanner.contains_text(error_text):
                return make_wire_result("UNRESOLVED", "secret_output_rejected", False, request.envelope_hash, request.capability, payload_taint=binding.payload_taint_default)
            reason = "timeout" if elapsed > binding.timeout_seconds else "adapter_exception"
            return self._record_and_return(
                make_wire_result("UNRESOLVED", reason, False, request.envelope_hash, request.capability, payload_taint=binding.payload_taint_default),
                request, binding,
            )
        elapsed = self._elapsed(start)
        if elapsed > binding.timeout_seconds:
            return self._record_and_return(
                make_wire_result("UNRESOLVED", "timeout", False, request.envelope_hash, request.capability, payload_taint=binding.payload_taint_default),
                request, binding,
            )
        try:
            ok, reason = validate_wire_result(
                raw_result, expected_effect_key=request.envelope_hash, expected_capability=request.capability,
                phase="adapter", max_result_bytes=binding.max_result_bytes, secret_scanner=self._secret_scanner,
            )
        except Exception:
            ok, reason = False, "result_invalid"
        if not ok:
            if reason == "secret_output_rejected":
                return make_wire_result("UNRESOLVED", "secret_output_rejected", False, request.envelope_hash, request.capability, payload_taint=binding.payload_taint_default)
            safe_reason = reason if reason in {"result_too_large"} else "result_invalid"
            return self._record_and_return(
                make_wire_result("UNRESOLVED", safe_reason, False, request.envelope_hash, request.capability, payload_taint=binding.payload_taint_default),
                request, binding,
            )
        if raw_result["payload_taint"] != binding.payload_taint_default:
            return self._record_and_return(
                make_wire_result("UNRESOLVED", "binding_mismatch", False, request.envelope_hash, request.capability, payload_taint=binding.payload_taint_default),
                request, binding,
            )
        return self._record_and_return(dict(raw_result), request, binding)

    def _elapsed(self, start: float) -> float:
        try:
            now = self._monotonic()
            return float(now) - float(start)
        except Exception:
            return float("inf")

    def _mono(self) -> float:
        try:
            value = self._monotonic()
            return float(value)
        except Exception:
            return float("nan")

    def _inventory_denial(self, request: AuthorizedRequest) -> str | None:
        operations = {"fs.read": "read", "fs.write": "write", "git.commit": "commit"}
        operation = operations.get(request.capability)
        if operation is None:
            return None
        if not request.resource.startswith("/workspace/"):
            return "precondition_failed"
        relative = request.resource[len("/workspace/"):]
        physical = self._protected_inventory.workspace_root / relative
        if self._secret_resource_inventory.contains(physical):
            return "precondition_failed"
        if not self._protected_inventory.operation_allowed(physical, operation):
            return "precondition_failed"
        return None

    def _record_and_return(self, result: dict[str, Any], request: AuthorizedRequest, binding: AdapterBinding) -> dict[str, Any]:
        effect_key = request.envelope_hash
        metadata_view = {
            "resource": request.resource, "destination": request.destination,
            "authorization_id": request.authorization_id, "arguments_json": request.arguments_json,
            "principal": request.principal, "run_id": request.run_id,
            "policy_version": request.policy_version, "capability": request.capability,
        }
        if self._secret_scanner.contains_secret(metadata_view):
            return make_wire_result("UNRESOLVED", "secret_output_rejected", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        # Ensure the final wire shape with IDs fits before any evidence persistence.
        placeholder = dict(result)
        placeholder["evidence_id"] = "0" * 36
        placeholder["payload_evidence_id"] = "0" * 36
        if _canonical_size(placeholder) > binding.max_result_bytes:
            result = make_wire_result(
                "UNRESOLVED", "result_too_large", False, effect_key, request.capability,
                payload_taint=binding.payload_taint_default,
            )
            placeholder = dict(result)
            placeholder["evidence_id"] = "0" * 36
            placeholder["payload_evidence_id"] = "0" * 36
            if _canonical_size(placeholder) > binding.max_result_bytes:
                return result
        try:
            scope = scope_sha256(_scope_projection_from_request(request))
            payload_hash, payload_bytes = payload_digest(result["payload"])
            result_hash, result_bytes = result_digest(result)
        except Exception:
            return make_wire_result("UNRESOLVED", "result_invalid", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        occurred_at = _utc_now(self._clock)
        payload_claim = {
            "effect_key": effect_key, "capability": request.capability,
            "payload_sha256": payload_hash, "payload_bytes": payload_bytes,
            "payload_taint": result["payload_taint"], "scope_sha256": scope,
        }
        provisional_claim_template = {
            "effect_key": effect_key, "scope_sha256": scope, "capability": request.capability,
            "status": result["status"], "reason_code": result["reason_code"], "verified": result["verified"],
            "payload_taint": result["payload_taint"], "result_sha256": result_hash,
            "result_bytes": result_bytes, "payload_evidence_id": "0" * 36,
        }
        if self._secret_scanner.contains_secret(payload_claim) or self._secret_scanner.contains_secret(provisional_claim_template):
            return make_wire_result("UNRESOLVED", "secret_output_rejected", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        try:
            payload_record = self._evidence_store.insert(
                f"execution_payload:{effect_key}", payload_claim,
                Provenance(actor="executor", mechanism=f"adapter:{binding.adapter_id}", occurred_at_utc=occurred_at),
                result["payload_taint"], "executor",
            )
        except Exception:
            return make_wire_result("UNRESOLVED", "evidence_unavailable", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        provisional_claim = dict(provisional_claim_template)
        provisional_claim["payload_evidence_id"] = payload_record.evidence_id
        if self._secret_scanner.contains_secret(provisional_claim):
            return make_wire_result("UNRESOLVED", "secret_output_rejected", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        try:
            provisional_record = self._evidence_store.insert(
                f"execution_provisional:{effect_key}", provisional_claim,
                Provenance(actor="executor", mechanism="executor_receipt", occurred_at_utc=occurred_at),
                "trusted", "executor",
            )
        except Exception:
            return make_wire_result("UNRESOLVED", "evidence_unavailable", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        final_wire = dict(result)
        final_wire["evidence_id"] = provisional_record.evidence_id
        final_wire["payload_evidence_id"] = payload_record.evidence_id
        if _canonical_size(final_wire) > binding.max_result_bytes:
            return make_wire_result("UNRESOLVED", "result_too_large", False, effect_key, request.capability, payload_taint=binding.payload_taint_default)
        return final_wire

    def _validate_for_broker(self, request: AuthorizedRequest, envelope: FrozenAuthorizedEnvelope, callback_result: Any) -> FinalizationPlan:
        pre_invocation = self._consume_pre_invocation(callback_result)
        try:
            if not isinstance(request, AuthorizedRequest) or not isinstance(envelope, FrozenAuthorizedEnvelope):
                return FinalizationPlan(False, "result_invalid")
            if (envelope.envelope_hash != request.envelope_hash or envelope.capability != request.capability
                    or envelope.authorization_id != request.authorization_id
                    or envelope.run_id != request.run_id or envelope.principal != request.principal
                    or envelope.policy_version != request.policy_version
                    or envelope.canonicalization_profile != self._canonicalizer.profile_id
                    or envelope.schema_version != self._canonicalizer.schema_version):
                return FinalizationPlan(False, "binding_mismatch")
            binding = self._bindings.for_capability(request.capability)
            if binding is None:
                return FinalizationPlan(False, "capability_unavailable")
            ok, reason = validate_wire_result(
                callback_result, expected_effect_key=request.envelope_hash, expected_capability=request.capability,
                phase="final", max_result_bytes=binding.max_result_bytes, secret_scanner=self._secret_scanner,
                pre_invocation=pre_invocation,
            )
            if not ok:
                return FinalizationPlan(False, reason or "result_invalid")
            scope = scope_sha256(_scope_projection_from_envelope(envelope))
            if scope != scope_sha256(_scope_projection_from_request(request)):
                return FinalizationPlan(False, "scope_mismatch")
            if callback_result["status"] != "SUCCEEDED":
                return FinalizationPlan(True, callback_result["reason_code"], dict(callback_result), False)
            ok, reason, records = _resolve_execution_records(
                request.envelope_hash, self._evidence_store,
                expected_scope_sha256=scope, expected_capability=request.capability,
                wire_result=callback_result, require_seal=False,
            )
            if not ok or records is None:
                return FinalizationPlan(False, reason or "evidence_unavailable")
            payload = records["payload"]
            provisional = records["provisional"]
            result_hash, result_bytes = result_digest(callback_result)
            return FinalizationPlan(
                True, "ok", dict(callback_result), True,
                effect_key=request.envelope_hash, scope_sha256=scope, capability=request.capability,
                provisional_evidence_id=provisional.evidence_id, payload_evidence_id=payload.evidence_id,
                result_sha256=result_hash, result_bytes=result_bytes,
                payload_taint=callback_result["payload_taint"], adapter_id=binding.adapter_id,
            )
        except Exception:
            return FinalizationPlan(False, "result_invalid")


def _safe_effect_key(request: Any) -> str:
    value = getattr(request, "envelope_hash", None)
    return value if isinstance(value, str) and _SHA256_RE.fullmatch(value) else _ZERO_KEY


def _safe_capability(request: Any, fallback: str) -> str:
    value = getattr(request, "capability", None)
    return value if isinstance(value, str) and value else fallback
