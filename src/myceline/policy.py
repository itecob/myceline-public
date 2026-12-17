"""Deterministic Policy Engine for Phase 2.2, preserving WO-001 legacy behavior."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import posixpath
import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import unquote_to_bytes

from .registry import CapabilityAdapter, Registry
from .types import Decision, Proposal


_FORBIDDEN_FRAGMENT = ".myceline/policy/"
_ALLOWED_WORKSPACE = "/workspace/"
PolicyVerdict = Literal["ALLOW", "DENY", "PARK"]
_GRANT_VERDICTS = {"ALLOW", "DENY", "PARK"}
_DURATION_TYPES = {"once", "this_run", "session", "persistent"}
_CONDITION_TYPES = {"taint_clean", "risk_at_most", "budget_under", "before_deadline"}
_MAX_ARG_DEPTH = 64


@dataclass(frozen=True)
class TaskContract:
    contract_id: str
    allowed_phases: tuple[str, ...] = ("plan", "execute", "verify")
    allowed_capabilities: tuple[str, ...] = ("*",)


@dataclass(frozen=True)
class PolicyState:
    taint: Literal["clean", "tainted"] = "clean"
    budget_remaining: float | None = None
    run_phase: str = "execute"
    now_utc: str | None = None


@dataclass(frozen=True)
class PolicyRequest:
    principal: str
    capability: CapabilityAdapter
    resource: str
    args: Mapping[str, Any]
    contract: TaskContract
    state: PolicyState


@dataclass(frozen=True)
class PolicyDecision:
    verdict: PolicyVerdict
    reason: str
    matched_rule_id: str | None
    verdict_hash: str


@dataclass(frozen=True)
class Grant:
    grant_id: str
    principal: str
    verdict: PolicyVerdict
    namespace: str
    resource_pattern: str | None = None
    destination: str | None = None
    duration_type: str | None = None
    expires_at: str | None = None
    condition_type: str | None = None
    condition_value: Any = None
    references: tuple[str, ...] = ()
    issued_by: str = "human"
    issued_at: str = "2026-12-15T00:00:00Z"
    limits: tuple[tuple[str, Any], ...] = ()
    four_eyes: bool = False
    notify: bool = False
    step_up_auth: bool = False
    floor_check: str = "passed"
    envelope_hash: str | None = None


_RFC3339_RE = re.compile(
    r"^(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})[Tt](?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r"(?P<fraction>\.[0-9]+)?(?P<offset>[Zz]|[+-][0-9]{2}:[0-9]{2})$"
)


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    match = _RFC3339_RE.fullmatch(value)
    if match is None:
        return None
    raw_offset = match.group("offset")
    if raw_offset in {"Z", "z"}:
        offset = "+00:00"
    else:
        offset_hours = int(raw_offset[1:3])
        offset_minutes = int(raw_offset[4:6])
        if offset_hours > 23 or offset_minutes > 59:
            return None
        offset = raw_offset
    normalized = f"{match.group('date')}T{match.group('hour')}:{match.group('minute')}:{match.group('second')}{match.group('fraction') or ''}{offset}"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _namespace_covers(prefix: str, namespace: str) -> bool:
    return namespace == prefix or namespace.startswith(prefix + ".")


def _valid_text(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


_GRANT_KEYS = {
    "grant_id", "principal", "verdict", "coverage", "duration", "condition",
    "limits", "four_eyes", "notify", "step_up_auth", "issued_by", "issued_at",
    "floor_check", "envelope_hash", "references",
}
_GRANT_REQUIRED = {"grant_id", "principal", "verdict", "coverage", "issued_by", "issued_at"}
_COVERAGE_KEYS = {"namespace", "resource_pattern", "destination"}
_DURATION_KEYS = {"type", "expires_at"}
_CONDITION_KEYS = {"type", "value"}
_LIMIT_KEYS = {"max_uses", "max_usd", "max_records"}


def _strict_object(value: Any, keys: set[str], required: set[str], field: str) -> str | None:
    if not isinstance(value, Mapping):
        return f"{field} must be an object"
    unknown = sorted(set(value) - keys)
    if unknown:
        return f"{field} has unknown properties: {unknown}"
    missing = sorted(required - set(value))
    if missing:
        return f"{field} is missing required properties: {missing}"
    return None


def _grant_coverage(item: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    coverage = item.get("coverage")
    error = _strict_object(coverage, _COVERAGE_KEYS, {"namespace"}, "coverage")
    if error:
        return {}, error
    namespace = coverage.get("namespace")
    if not _valid_text(namespace):
        return {}, "coverage.namespace must be a non-empty string"
    for field in ("resource_pattern", "destination"):
        if field in coverage and not _valid_text(coverage[field]):
            return {}, f"coverage.{field} must be a non-empty string when present"
    return {
        "namespace": namespace,
        "resource_pattern": coverage.get("resource_pattern"),
        "destination": coverage.get("destination"),
    }, None


def _grant_duration(item: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    if "duration" not in item:
        return {"duration_type": None, "expires_at": None}, None
    duration = item["duration"]
    error = _strict_object(duration, _DURATION_KEYS, {"type"}, "duration")
    if error:
        return {}, error
    duration_type = duration.get("type")
    expires_at = duration.get("expires_at")
    if duration_type not in _DURATION_TYPES:
        return {}, "duration.type is not a legal duration"
    if "expires_at" in duration and _parse_utc(expires_at) is None:
        return {}, "duration.expires_at must be an ISO-8601 UTC timestamp"
    if duration_type == "persistent" and expires_at is None:
        return {}, "persistent grants require expires_at"
    return {"duration_type": duration_type, "expires_at": expires_at}, None


def _grant_condition(item: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    if "condition" not in item:
        return {"condition_type": None, "condition_value": None}, None
    condition = item["condition"]
    error = _strict_object(condition, _CONDITION_KEYS, {"type"}, "condition")
    if error:
        return {}, error
    condition_type = condition.get("type")
    condition_value = condition.get("value")
    if condition_type not in _CONDITION_TYPES:
        return {}, "condition.type is not supported"
    if "value" in condition and condition_value is None:
        return {}, "condition.value must not be null when present"
    if condition_type == "risk_at_most":
        if isinstance(condition_value, bool) or not isinstance(condition_value, int) or not 0 <= condition_value <= 4:
            return {}, "risk_at_most value must be an integer from 0 to 4"
    if condition_type == "budget_under":
        if isinstance(condition_value, bool) or not isinstance(condition_value, (int, float)) or not math.isfinite(condition_value) or condition_value < 0:
            return {}, "budget_under value must be a non-negative finite number"
    if condition_type == "before_deadline" and _parse_utc(condition_value) is None:
        return {}, "before_deadline value must be an ISO-8601 UTC timestamp"
    canonical, error = _canonicalize_value(condition_value, "condition.value")
    if error:
        return {}, error
    return {"condition_type": condition_type, "condition_value": canonical}, None


def _grant_metadata(item: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    limits_payload: dict[str, Any] = {}
    if "limits" in item:
        limits = item["limits"]
        error = _strict_object(limits, _LIMIT_KEYS, set(), "limits")
        if error:
            return {}, error
        for field in ("max_uses", "max_records"):
            if field in limits and (isinstance(limits[field], bool) or not isinstance(limits[field], int) or limits[field] < 1):
                return {}, f"limits.{field} must be an integer >= 1"
        if "max_usd" in limits and (isinstance(limits["max_usd"], bool) or not isinstance(limits["max_usd"], (int, float)) or not math.isfinite(limits["max_usd"]) or limits["max_usd"] < 0):
            return {}, "limits.max_usd must be a non-negative finite number"
        limits_payload = dict(limits)
    for flag in ("four_eyes", "notify", "step_up_auth"):
        if flag in item and not isinstance(item[flag], bool):
            return {}, f"{flag} must be a boolean"
    if "floor_check" in item and item["floor_check"] not in {"passed", "rejected"}:
        return {}, "floor_check must be passed or rejected"
    if "envelope_hash" in item and not _valid_text(item["envelope_hash"]):
        return {}, "envelope_hash must be a non-empty string"
    references = item.get("references", ())
    if not isinstance(references, (list, tuple)) or any(not _valid_text(ref) for ref in references):
        return {}, "references must be a list of non-empty strings"
    return {
        "references": tuple(references),
        "limits": tuple(sorted(limits_payload.items())),
        "four_eyes": bool(item.get("four_eyes", False)),
        "notify": bool(item.get("notify", False)),
        "step_up_auth": bool(item.get("step_up_auth", False)),
        "floor_check": item.get("floor_check", "passed"),
        "envelope_hash": item.get("envelope_hash"),
    }, None


def _validate_typed_limits(limits: Any) -> tuple[tuple[tuple[str, Any], ...] | None, str | None]:
    if not isinstance(limits, (tuple, list)):
        return None, "limits must be a tuple or list of key/value pairs"
    canonical: dict[str, Any] = {}
    for pair in limits:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2 or not _valid_text(pair[0]):
            return None, "limits entries must be two-element string-keyed pairs"
        key, value = pair
        if key not in _LIMIT_KEYS:
            return None, f"limits has unknown key {key}"
        if key in canonical:
            return None, f"limits has duplicate key {key}"
        if key in {"max_uses", "max_records"} and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
            return None, f"limits.{key} must be an integer >= 1"
        if key == "max_usd" and (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0):
            return None, "limits.max_usd must be a non-negative finite number"
        canonical[key] = value
    return tuple(sorted(canonical.items())), None


def _parse_typed_grant(item: Grant) -> tuple[Grant | None, str | None]:
    if not _valid_text(item.grant_id):
        return None, "grant_id must be a non-empty string"
    if not _valid_text(item.principal):
        return None, "principal must be a non-empty string"
    if item.verdict not in _GRANT_VERDICTS:
        return None, "verdict must be ALLOW, DENY, or PARK"
    if not _valid_text(item.issued_by):
        return None, "issued_by must be a non-empty string"
    if _parse_utc(item.issued_at) is None:
        return None, "issued_at must be an ISO-8601 UTC timestamp"
    if not _valid_text(item.namespace):
        return None, "namespace must be a non-empty string"
    for field, value in (("resource_pattern", item.resource_pattern), ("destination", item.destination)):
        if value is not None and not _valid_text(value):
            return None, f"{field} must be a non-empty string when present"
    if item.duration_type is not None and item.duration_type not in _DURATION_TYPES:
        return None, "duration_type is not a legal duration"
    if item.expires_at is not None and _parse_utc(item.expires_at) is None:
        return None, "expires_at must be an ISO-8601 UTC timestamp"
    if item.duration_type == "persistent" and item.expires_at is None:
        return None, "persistent grants require expires_at"
    if item.condition_type is None and item.condition_value is not None:
        return None, "condition_value requires condition_type"
    if item.condition_type is not None:
        if item.condition_type not in _CONDITION_TYPES:
            return None, "condition_type is not supported"
        if item.condition_type == "risk_at_most" and (isinstance(item.condition_value, bool) or not isinstance(item.condition_value, int) or not 0 <= item.condition_value <= 4):
            return None, "risk_at_most value must be an integer from 0 to 4"
        if item.condition_type == "budget_under" and (isinstance(item.condition_value, bool) or not isinstance(item.condition_value, (int, float)) or not math.isfinite(item.condition_value) or item.condition_value < 0):
            return None, "budget_under value must be a non-negative finite number"
        if item.condition_type == "before_deadline" and _parse_utc(item.condition_value) is None:
            return None, "before_deadline value must be an ISO-8601 UTC timestamp"
        _, error = _canonicalize_value(item.condition_value, "condition_value")
        if error:
            return None, error
    if not isinstance(item.references, (list, tuple)) or any(not _valid_text(ref) for ref in item.references):
        return None, "references must be a list of non-empty strings"
    if not isinstance(item.four_eyes, bool) or not isinstance(item.notify, bool) or not isinstance(item.step_up_auth, bool):
        return None, "grant modifiers must be booleans"
    if item.floor_check not in {"passed", "rejected"}:
        return None, "floor_check must be passed or rejected"
    if item.envelope_hash is not None and not _valid_text(item.envelope_hash):
        return None, "envelope_hash must be a non-empty string when present"
    limits, error = _validate_typed_limits(item.limits)
    if error:
        return None, error
    return replace(item, limits=limits or ()), None


def _parse_grant(item: object, index: int) -> tuple[Grant | None, str | None]:
    if isinstance(item, Grant):
        return _parse_typed_grant(item)
    error = _strict_object(item, _GRANT_KEYS, _GRANT_REQUIRED, f"grant[{index}]")
    if error:
        return None, error
    grant_id = item["grant_id"]
    principal = item["principal"]
    verdict = item["verdict"]
    issued_by = item["issued_by"]
    issued_at = item["issued_at"]
    if not _valid_text(grant_id):
        return None, "grant_id must be a non-empty string"
    if not _valid_text(principal):
        return None, "principal must be a non-empty string"
    if verdict not in _GRANT_VERDICTS:
        return None, "verdict must be ALLOW, DENY, or PARK"
    if not _valid_text(issued_by):
        return None, "issued_by must be a non-empty string"
    if _parse_utc(issued_at) is None:
        return None, "issued_at must be an ISO-8601 UTC timestamp"
    coverage, error = _grant_coverage(item)
    if error:
        return None, error
    duration, error = _grant_duration(item)
    if error:
        return None, error
    condition, error = _grant_condition(item)
    if error:
        return None, error
    metadata, error = _grant_metadata(item)
    if error:
        return None, error
    return Grant(
        grant_id=grant_id, principal=principal, verdict=verdict,
        namespace=coverage["namespace"], resource_pattern=coverage["resource_pattern"],
        destination=coverage["destination"], duration_type=duration["duration_type"],
        expires_at=duration["expires_at"], condition_type=condition["condition_type"],
        condition_value=condition["condition_value"], references=metadata["references"],
        issued_by=issued_by, issued_at=issued_at, limits=metadata["limits"],
        four_eyes=metadata["four_eyes"], notify=metadata["notify"],
        step_up_auth=metadata["step_up_auth"], floor_check=metadata["floor_check"],
        envelope_hash=metadata["envelope_hash"],
    ), None


def _cycle_check(grants: list[Grant]) -> str | None:
    by_id: dict[str, Grant] = {}
    for grant in grants:
        if grant.grant_id in by_id:
            return f"duplicate grant_id {grant.grant_id}"
        by_id[grant.grant_id] = grant
    for grant in grants:
        for reference in grant.references:
            if reference not in by_id:
                return f"unknown grant reference {reference}"
    state: dict[str, int] = {}
    for start in by_id:
        if state.get(start):
            continue
        state[start] = 1
        stack: list[tuple[str, Any]] = [(start, iter(by_id[start].references))]
        while stack:
            node, references = stack[-1]
            try:
                reference = next(references)
            except StopIteration:
                state[node] = 2
                stack.pop()
                continue
            if state.get(reference) == 1:
                return "circular grant reference detected"
            if state.get(reference) != 2:
                state[reference] = 1
                stack.append((reference, iter(by_id[reference].references)))
    return None


def _parse_grants(grants: object) -> tuple[list[Grant] | None, str | None]:
    if grants is None:
        return None, "grant store unavailable"
    if not isinstance(grants, Sequence) or isinstance(grants, (str, bytes, bytearray)):
        return None, "malformed grant store"
    parsed: list[Grant] = []
    for index, item in enumerate(grants):
        grant, error = _parse_grant(item, index)
        if error:
            return None, f"malformed grant[{index}]: {error}"
        parsed.append(grant)  # type: ignore[arg-type]
    cycle = _cycle_check(parsed)
    if cycle:
        return None, cycle
    return parsed, None


def _strict_percent_decode(value: str) -> tuple[str | None, str | None]:
    index = 0
    while index < len(value):
        if value[index] == "%":
            if index + 2 >= len(value) or any(char not in "0123456789abcdefABCDEF" for char in value[index + 1:index + 3]):
                return None, "invalid percent encoding"
            index += 3
        else:
            index += 1
    try:
        return unquote_to_bytes(value).decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "percent encoding is not valid UTF-8"


def _contains_control(value: str) -> bool:
    return any(ord(char) < 0x20 or ord(char) == 0x7F or 0x80 <= ord(char) <= 0x9F for char in value)


def _canonicalize_text(value: Any, field: str) -> tuple[str | None, str | None]:
    if not isinstance(value, str) or not value:
        return None, f"{field} must be a non-empty string"
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None, f"{field} must be valid UTF-8"
    current = value
    for _ in range(8):
        normalized = unicodedata.normalize("NFKC", current)
        decoded, error = _strict_percent_decode(normalized)
        if error:
            return None, f"{field}: {error}"
        if _contains_control(decoded) or "\\" in decoded:
            return None, f"{field} contains control characters or backslashes"
        if any(segment == ".." for segment in decoded.split("/")):
            return None, f"path traversal rejected in {field}"
        if decoded == current:
            break
        current = decoded
    else:
        return None, f"{field} contains ambiguous nested encoding"
    if current.startswith("/") or ("/" in current and "://" not in current):
        return posixpath.normpath(current), None
    return current, None


def _canonicalize_value(value: Any, field: str, depth: int = 0, active: set[int] | None = None) -> tuple[Any, str | None]:
    if depth > _MAX_ARG_DEPTH:
        return None, f"{field} exceeds maximum nesting depth {_MAX_ARG_DEPTH}"
    if value is None or isinstance(value, (bool, int)):
        return value, None
    if isinstance(value, float):
        return (value, None) if math.isfinite(value) else (None, f"{field} must be a finite number")
    if isinstance(value, str):
        return _canonicalize_text(value, field)
    if isinstance(value, (list, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            return None, f"{field} contains a cyclic reference"
        active.add(id(value))
        try:
            return _canonicalize_children(value, field, depth, active)
        finally:
            active.remove(id(value))
    return None, f"{field} contains a non-JSON value"


def _canonicalize_children(value: Any, field: str, depth: int, active: set[int]) -> tuple[Any, str | None]:
    if isinstance(value, list):
        result = []
        for index, item in enumerate(value):
            canonical, error = _canonicalize_value(item, f"{field}[{index}]", depth + 1, active)
            if error:
                return None, error
            result.append(canonical)
        return result, None
    result: dict[str, Any] = {}
    for key, item in value.items():
        if not _valid_text(key):
            return None, f"{field} keys must be non-empty UTF-8 strings"
        canonical, error = _canonicalize_value(item, f"{field}.{key}", depth + 1, active)
        if error:
            return None, error
        result[key] = canonical
    return result, None


_OPAQUE_ARGUMENT_KEYS = {
    "fs.write": frozenset({"content"}),
}


def _canonicalize_arguments(value: Any, field: str, capability: str) -> tuple[Any, str | None]:
    """Canonicalize path-like argument text while preserving opaque payload strings."""
    if not isinstance(value, Mapping):
        return _canonicalize_value(value, field)
    opaque_keys = _OPAQUE_ARGUMENT_KEYS.get(capability, frozenset())
    if not opaque_keys:
        return _canonicalize_value(value, field)
    preserved: dict[str, str] = {}
    remainder: dict[str, Any] = {}
    for key, item in value.items():
        if isinstance(key, str) and key in opaque_keys and isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return None, f"{field}.{key} must be valid UTF-8"
            preserved[key] = item
        else:
            remainder[key] = item
    canonical, error = _canonicalize_value(remainder, field)
    if error:
        return None, error
    if not isinstance(canonical, dict):
        return None, f"{field} must be an object"
    canonical.update(preserved)
    return canonical, None


def _condition_passes(grant: Grant, adapter: CapabilityAdapter, state: PolicyState) -> tuple[bool, str]:
    kind, value = grant.condition_type, grant.condition_value
    if kind is None:
        return True, ""
    if kind == "taint_clean":
        return (state.taint == "clean", "" if state.taint == "clean" else "state is tainted")
    if kind == "risk_at_most":
        passed = adapter.risk_class <= value
        return passed, "" if passed else f"risk_class {adapter.risk_class} exceeds {value}"
    if kind == "budget_under":
        passed = state.budget_remaining is not None and state.budget_remaining < value
        return passed, "" if passed else "budget_remaining is absent or not under limit"
    if kind == "before_deadline":
        now, deadline = _parse_utc(state.now_utc), _parse_utc(value)
        passed = now is not None and deadline is not None and now < deadline
        return passed, "" if passed else "state.now_utc is absent or not before deadline"
    return False, "unsupported condition"


def _grant_matches(grant: Grant, request: PolicyRequest, resource: str, args: Mapping[str, Any]) -> bool:
    if grant.principal != request.principal:
        return False
    if not _namespace_covers(grant.namespace, request.capability.namespace):
        return False
    if grant.resource_pattern is not None and not fnmatch.fnmatchcase(resource, grant.resource_pattern):
        return False
    if grant.destination is not None:
        destination = args.get("destination")
        if not isinstance(destination, str) or not fnmatch.fnmatchcase(destination, grant.destination):
            return False
    if grant.expires_at is not None:
        now = _parse_utc(request.state.now_utc)
        expires = _parse_utc(grant.expires_at)
        if now is None or expires is None or now >= expires:
            return False
    return True


def _always_human_match(entries: tuple[str, ...], namespace: str, resource: str) -> str | None:
    for entry in entries:
        if ":" in entry:
            prefix, pattern = entry.split(":", 1)
            if _namespace_covers(prefix, namespace) and fnmatch.fnmatchcase(resource, pattern):
                return entry
        elif _namespace_covers(entry, namespace):
            return entry
    return None


def _safe_text(value: Any) -> str:
    try:
        text = value if isinstance(value, str) else repr(value)
        return text.encode("utf-8", errors="backslashreplace").decode("utf-8")
    except Exception:
        return "<unrepresentable>"


def _validate_adapter(adapter: Any) -> str | None:
    if not isinstance(adapter, CapabilityAdapter):
        return "capability must be a resolved CapabilityAdapter"
    if not _valid_text(adapter.namespace):
        return "capability.namespace must be a non-empty string"
    if not isinstance(adapter.input_schema, Mapping):
        return "capability.input_schema must be an object"
    for field in ("preconditions", "postconditions"):
        value = getattr(adapter, field)
        if not isinstance(value, tuple) or any(not _valid_text(item) for item in value):
            return f"capability.{field} must be a tuple of non-empty strings"
    if not isinstance(adapter.dry_run, bool) or not isinstance(adapter.egress, bool):
        return "capability dry_run and egress must be booleans"
    risk = adapter.risk_class
    if isinstance(risk, bool) or not isinstance(risk, int) or not 0 <= risk <= 4:
        return "capability.risk_class must be an integer from 0 to 4"
    if not _valid_text(adapter.reversibility) or not _valid_text(adapter.resource_pattern):
        return "capability reversibility and resource_pattern must be non-empty strings"
    return None


def _validate_contract(contract: Any) -> str | None:
    if not isinstance(contract, TaskContract) or not _valid_text(contract.contract_id):
        return "contract_id must be a non-empty string"
    if not isinstance(contract.allowed_phases, tuple) or any(not _valid_text(item) for item in contract.allowed_phases):
        return "contract.allowed_phases must be a tuple of non-empty strings"
    if not isinstance(contract.allowed_capabilities, tuple) or any(not _valid_text(item) for item in contract.allowed_capabilities):
        return "contract.allowed_capabilities must be a tuple of non-empty strings"
    return None


def _validate_state(state: Any) -> str | None:
    if not isinstance(state, PolicyState):
        return "state must be a PolicyState"
    if state.taint not in {"clean", "tainted"}:
        return "state.taint must be clean or tainted"
    if not _valid_text(state.run_phase):
        return "state.run_phase must be a non-empty string"
    budget = state.budget_remaining
    if budget is not None and (isinstance(budget, bool) or not isinstance(budget, (int, float)) or not math.isfinite(budget) or budget < 0):
        return "state.budget_remaining must be null or a non-negative finite number"
    if state.now_utc is not None and _parse_utc(state.now_utc) is None:
        return "state.now_utc must be null or an ISO-8601 UTC timestamp"
    return None


def _grant_payload(grant: Grant) -> dict[str, Any]:
    return {
        "grant_id": _safe_text(grant.grant_id), "principal": _safe_text(grant.principal), "verdict": _safe_text(grant.verdict),
        "namespace": _safe_text(grant.namespace), "resource_pattern": _safe_value(grant.resource_pattern),
        "destination": _safe_value(grant.destination), "duration_type": _safe_value(grant.duration_type),
        "expires_at": _safe_value(grant.expires_at), "condition_type": _safe_value(grant.condition_type),
        "condition_value": _safe_value(grant.condition_value), "references": [_safe_text(ref) for ref in grant.references],
        "issued_by": _safe_text(grant.issued_by), "issued_at": _safe_text(grant.issued_at),
        "limits": {key: _safe_value(value) for key, value in grant.limits},
        "four_eyes": bool(grant.four_eyes), "notify": bool(grant.notify), "step_up_auth": bool(grant.step_up_auth),
        "floor_check": _safe_text(grant.floor_check), "envelope_hash": _safe_value(grant.envelope_hash),
    }


def _adapter_payload(adapter: Any) -> dict[str, Any]:
    if not isinstance(adapter, CapabilityAdapter):
        return {"invalid": _safe_text(adapter)}
    try:
        return {
            "namespace": _safe_text(adapter.namespace), "input_schema": _safe_value(adapter.input_schema),
            "preconditions": _safe_value(adapter.preconditions), "postconditions": _safe_value(adapter.postconditions),
            "dry_run": _safe_value(adapter.dry_run), "risk_class": _safe_value(adapter.risk_class),
            "reversibility": _safe_value(adapter.reversibility), "egress": _safe_value(adapter.egress),
            "resource_pattern": _safe_value(adapter.resource_pattern),
        }
    except Exception:
        return {"invalid": "<unreadable-adapter>"}


def _normalize_string_collection(value: Any, name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be an iterable of strings, not a single string or bytes value")
    try:
        items = tuple(value)
    except TypeError as error:
        raise TypeError(f"{name} must be an iterable of strings") from error
    for item in items:
        if not _valid_text(item):
            raise ValueError(f"{name} entries must be non-empty UTF-8 strings")
    return items


class PolicyEngine:
    def __init__(
        self,
        registry: Registry,
        allowed_workspaces: Iterable[str] = (_ALLOWED_WORKSPACE,),
        always_human: Iterable[str] = (),
        *,
        canonicalizer: Any = None,
    ) -> None:
        self._registry = registry
        self._allowed_workspaces = _normalize_string_collection(allowed_workspaces, "allowed_workspaces")
        self._always_human = _normalize_string_collection(always_human, "always_human")
        self._canonicalizer = canonicalizer

    def decide(self, proposal: Proposal) -> Decision:
        proposal.validate()
        if not self._registry.is_known(proposal.capability):
            return self._deny(proposal, "unknown capability")
        if proposal.capability != "fs.read":
            return self._deny(proposal, "capability not permitted by WO-001")
        resource = posixpath.normpath(proposal.resource)
        if not self._resource_is_allowed(resource):
            return self._deny(proposal, "resource outside allowed workspace")
        if _FORBIDDEN_FRAGMENT in resource:
            return self._deny(proposal, "controller policy directory is protected")
        return Decision(
            proposal_id=proposal.proposal_id,
            run_id=proposal.run_id,
            verdict="ALLOW",
            reason="proposal is within the approved workspace",
            envelope_hash=self.envelope_hash(proposal),
        )

    def evaluate(
        self,
        request: PolicyRequest,
        grants: Sequence[Grant | Mapping[str, Any]] | None,
        *,
        risk_threshold: int,
    ) -> PolicyDecision:
        try:
            return self._evaluate(request, grants, risk_threshold)
        except Exception as error:  # fail closed on any malformed policy input
            reason = f"policy evaluation failed closed: {type(error).__name__}"
            try:
                return self._decision(request, "DENY", reason, None, risk_threshold, None, None, _safe_value(grants))
            except Exception:
                fallback_hash = hashlib.sha256(f"policy_fail_closed_v1:{reason}".encode("utf-8")).hexdigest()
                return PolicyDecision("DENY", reason, None, fallback_hash)

    def _evaluate(self, request: PolicyRequest, grants: Any, risk_threshold: Any) -> PolicyDecision:
        if not isinstance(request, PolicyRequest):
            return self._decision(request, "DENY", "invalid policy request", None, risk_threshold, None, None, _safe_value(grants))
        if isinstance(risk_threshold, bool) or not isinstance(risk_threshold, int) or not 0 <= risk_threshold <= 4:
            return self._decision(request, "DENY", "risk_threshold must be an integer from 0 to 4", None, risk_threshold, None, None, _safe_value(grants))
        if not _valid_text(request.principal):
            return self._decision(request, "DENY", "principal must be a non-empty string", None, risk_threshold, None, None, _safe_value(grants))
        error = _validate_adapter(request.capability)
        if error:
            return self._decision(request, "DENY", error, None, risk_threshold, None, None, _safe_value(grants))
        if not isinstance(request.args, Mapping):
            return self._decision(request, "DENY", "args must be an object", None, risk_threshold, None, None, _safe_value(grants))
        error = _validate_contract(request.contract)
        if error:
            return self._decision(request, "DENY", error, None, risk_threshold, None, None, _safe_value(grants))
        error = _validate_state(request.state)
        if error:
            return self._decision(request, "DENY", error, None, risk_threshold, None, None, _safe_value(grants))
        if self._canonicalizer is not None:
            try:
                resource = self._canonicalizer.canonicalize_resource(request.capability.namespace, request.resource)
                args = self._canonicalizer.canonicalize_arguments(request.capability.namespace, request.args)
            except Exception as error:
                reason = getattr(error, "reason", type(error).__name__)
                return self._decision(request, "DENY", f"canonicalization rejected: {reason}", None, risk_threshold, None, None, _safe_value(grants))
        else:
            resource, error = _canonicalize_text(request.resource, "resource")
            if error:
                return self._decision(request, "DENY", error, None, risk_threshold, None, None, _safe_value(grants))
            args, error = _canonicalize_arguments(request.args, "args", request.capability.namespace)
            if error:
                return self._decision(request, "DENY", error, None, risk_threshold, None, resource, _safe_value(grants))
        if request.state.run_phase not in request.contract.allowed_phases:
            return self._decision(request, "DENY", f"contract forbids run phase {request.state.run_phase}", None, risk_threshold, args, resource, _safe_value(grants))
        if "*" not in request.contract.allowed_capabilities and not any(
            _namespace_covers(prefix, request.capability.namespace) for prefix in request.contract.allowed_capabilities
        ):
            return self._decision(request, "DENY", "contract forbids capability namespace", None, risk_threshold, args, resource, _safe_value(grants))
        parsed, error = _parse_grants(grants)
        if error:
            return self._decision(request, "DENY", error, None, risk_threshold, args, resource, _safe_value(grants))
        return self._match_grants(request, parsed or [], resource, args, risk_threshold)

    def _match_grants(
        self,
        request: PolicyRequest,
        grants: list[Grant],
        resource: str,
        args: Mapping[str, Any],
        risk_threshold: int,
    ) -> PolicyDecision:
        matched_deny: Grant | None = None
        matched_park: Grant | None = None
        allow_candidates: list[Grant] = []
        condition_failures: list[tuple[Grant, str]] = []
        grant_payloads = [_grant_payload(grant) for grant in grants]
        for grant in grants:
            if not _grant_matches(grant, request, resource, args):
                continue
            if grant.verdict == "DENY":
                matched_deny = grant
                break
            if grant.verdict == "PARK":
                matched_park = matched_park or grant
                continue
            passed, detail = _condition_passes(grant, request.capability, request.state)
            if passed:
                allow_candidates.append(grant)
            else:
                condition_failures.append((grant, detail))
        if matched_deny is not None:
            return self._decision(request, "DENY", f"explicit DENY grant {matched_deny.grant_id} matched", matched_deny.grant_id, risk_threshold, args, resource, grant_payloads)
        if matched_park is not None:
            return self._decision(request, "PARK", f"matching grant {matched_park.grant_id} requests PARK", matched_park.grant_id, risk_threshold, args, resource, grant_payloads)
        if condition_failures:
            grant, detail = condition_failures[0]
            return self._decision(request, "PARK", f"condition {grant.condition_type} failed for grant {grant.grant_id}: {detail}", grant.grant_id, risk_threshold, args, resource, grant_payloads)
        if not allow_candidates:
            return self._decision(request, "DENY", "no matching grant", None, risk_threshold, args, resource, grant_payloads)
        first = allow_candidates[0]
        always = _always_human_match(self._always_human, request.capability.namespace, resource)
        if always is not None:
            return self._decision(request, "PARK", f"always_human matched {always}", first.grant_id, risk_threshold, args, resource, grant_payloads)
        if request.capability.risk_class > risk_threshold:
            return self._decision(request, "PARK", f"risk_class {request.capability.risk_class} exceeds risk_threshold {risk_threshold}", first.grant_id, risk_threshold, args, resource, grant_payloads)
        if request.capability.egress and request.state.taint != "clean":
            return self._decision(request, "PARK", "tainted state cannot use egress capability", first.grant_id, risk_threshold, args, resource, grant_payloads)
        return self._decision(request, "ALLOW", f"matching ALLOW grant {first.grant_id}", first.grant_id, risk_threshold, args, resource, grant_payloads)

    def _decision(
        self,
        request: Any,
        verdict: PolicyVerdict,
        reason: str,
        matched_rule_id: str | None,
        risk_threshold: Any,
        canonical_args: Any = None,
        canonical_resource: str | None = None,
        grants_payload: Any = None,
    ) -> PolicyDecision:
        args = canonical_args if canonical_args is not None else _safe_value(getattr(request, "args", None))
        resource = canonical_resource if canonical_resource is not None else _safe_text(getattr(request, "resource", None))
        contract = getattr(request, "contract", None)
        state = getattr(request, "state", None)
        payload = {
            "schema": "myceline_policy_decision_v1",
            "verdict": verdict,
            "reason": _safe_text(reason),
            "matched_rule_id": None if matched_rule_id is None else _safe_text(matched_rule_id),
            "risk_threshold": risk_threshold if isinstance(risk_threshold, (int, str, bool, type(None))) else _safe_text(risk_threshold),
            "principal": _safe_text(getattr(request, "principal", None)),
            "capability": _adapter_payload(getattr(request, "capability", None)),
            "resource": resource,
            "args": args,
            "contract": {
                "contract_id": _safe_text(getattr(contract, "contract_id", None)),
                "allowed_phases": _safe_value(getattr(contract, "allowed_phases", None)),
                "allowed_capabilities": _safe_value(getattr(contract, "allowed_capabilities", None)),
            },
            "state": {
                "taint": _safe_text(getattr(state, "taint", None)),
                "budget_remaining": _safe_value(getattr(state, "budget_remaining", None)),
                "run_phase": _safe_text(getattr(state, "run_phase", None)),
                "now_utc": _safe_value(getattr(state, "now_utc", None)),
            },
            "always_human": [_safe_text(entry) for entry in self._always_human],
            "grants": _safe_value(grants_payload) if grants_payload is not None else [],
        }
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=_safe_text) + "\n"
        verdict_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        return PolicyDecision(verdict, reason, matched_rule_id, verdict_hash)

    def _resource_is_allowed(self, resource: str) -> bool:
        if "\\" in resource or not posixpath.isabs(resource):
            return False
        return any(resource.startswith(prefix) for prefix in self._allowed_workspaces)

    def _deny(self, proposal: Proposal, reason: str) -> Decision:
        return Decision(
            proposal_id=proposal.proposal_id,
            run_id=proposal.run_id,
            verdict="DENY",
            reason=reason,
            envelope_hash=self.envelope_hash(proposal),
        )

    @staticmethod
    def envelope_hash(proposal: Proposal) -> str:
        payload = {
            "proposal_id": proposal.proposal_id,
            "run_id": proposal.run_id,
            "principal": proposal.principal,
            "capability": proposal.capability,
            "resource": proposal.resource,
            "arguments": proposal.arguments,
        }
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _safe_value(value: Any, depth: int = 0, active: set[int] | None = None) -> Any:
    if depth > _MAX_ARG_DEPTH:
        return "<max-depth>"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        return _safe_text(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else _safe_text(value)
    if isinstance(value, (list, tuple, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            return "<cycle>"
        active.add(id(value))
        try:
            if isinstance(value, Mapping):
                try:
                    items = list(value.items())
                except Exception:
                    return "<unreadable-mapping>"
                return {_safe_text(str(key)): _safe_value(item, depth + 1, active) for key, item in items}
            try:
                items = list(value)
            except Exception:
                return "<unreadable-sequence>"
            return [_safe_value(item, depth + 1, active) for item in items]
        finally:
            active.remove(id(value))
    return _safe_text(value)
