"""Permission actions derived from authoritative controller eligibility."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .events import ControllerEvent, new_event_id
from .floor import FloorResult
from .policy import Grant, PolicyDecision, PolicyEngine, PolicyRequest, PolicyState, TaskContract
from .project_store import ProjectRecord
from .registry import CapabilityAdapter, Registry

_DURATION_TYPES = {"once", "this_run", "session", "persistent"}
_CONDITION_TYPES = {"taint_clean", "risk_at_most", "budget_under", "before_deadline"}
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
)
def _parse_timestamp(value: str, *, reject_expired: bool = False) -> str:
    if _RFC3339_RE.fullmatch(value) is None:
        raise PermissionActionError("timestamp must be an RFC3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError) as error:
        raise PermissionActionError("timestamp is not a valid RFC3339 calendar value") from error
    if parsed.tzinfo is None:
        raise PermissionActionError("timestamp must include UTC Z")
    if reject_expired and parsed <= datetime.now(timezone.utc):
        raise PermissionActionError("timestamp is already expired")
    return value


_ALLOW_DURATION_SEMANTICS = (
    "Duration semantics: once is consumed on the first matching ALLOW decision; "
    "this_run and session are bound to the creating session; persistent requires a valid future expiry."
)
_DENY_DURATION_SEMANTICS = (
    "Duration semantics: once is consumed on the first matching explicit DENY decision; "
    "this_run and session are bound to the creating session; persistent requires a valid future expiry."
)


class PermissionActionError(ValueError):
    """A permission action is unavailable or its parameters are invalid."""


@dataclass(frozen=True)
class ActionParameter:
    parameter_id: str
    label: str
    required: bool
    default: str | None = None


@dataclass(frozen=True)
class PermissionAction:
    action_id: str
    title: str
    description: str
    available: bool
    unavailable_reason: str | None
    parameters: tuple[ActionParameter, ...] = ()
    consequence: str = ""

    @property
    def parameterized(self) -> bool:
        return bool(self.parameters)


@dataclass(frozen=True)
class ActionContext:
    project: ProjectRecord
    adapter: CapabilityAdapter | None
    policy_decision: PolicyDecision | None
    floor_result: FloorResult | None
    base_state: str | None = None


class PermissionActionCatalog:
    """Build contextual actions from actual registry/policy/floor eligibility."""

    def __init__(self, registry: Registry | None = None) -> None:
        self.registry = registry

    def actions(self, context: ActionContext) -> tuple[PermissionAction, ...]:
        adapter = context.adapter
        decision = context.policy_decision
        floor = context.floor_result
        registered = adapter is not None
        floor_ok = floor is None or floor.verdict == "PASS"
        policy_gate = decision is not None and decision.verdict in {"ALLOW", "PARK", "DENY"}
        can_grant = registered and floor_ok and policy_gate
        can_decline = decision is not None and context.base_state in {"PROPOSED", "ALLOWED", "PARKED"}

        decline = PermissionAction(
            action_id="decline_request",
            title="Decline this request",
            description="Record a decline for the current request only.",
            available=can_decline,
            unavailable_reason=(
                None
                if can_decline
                else "Decline applies only to pending or allowed requests; this request is already denied."
            ),
            consequence="No standing grant is created. Future requests are evaluated independently.",
        )
        allow_grant = PermissionAction(
            action_id="create_allow_grant",
            title="Create standing ALLOW grant",
            description="Grant future permission for matching requests after confirming scope and duration.",
            available=can_grant,
            unavailable_reason=self._grant_reason(registered, floor_ok, policy_gate),
            parameters=(
                ActionParameter("resource_pattern", "Resource pattern", True, adapter.resource_pattern if adapter else None),
                ActionParameter("duration_type", "Duration", True, "session"),
                ActionParameter("expires_at", "Expiry (RFC3339, optional)", False, None),
                ActionParameter("condition_type", "Condition (optional)", False, None),
                ActionParameter("condition_value", "Condition value", False, None),
            ),
            consequence=(
                "Creates a standing ALLOW grant. Explicit DENY and floor restrictions still take precedence. "
                + _ALLOW_DURATION_SEMANTICS
            ),
        )
        deny_grant = PermissionAction(
            action_id="create_deny_grant",
            title="Create standing DENY grant",
            description="Deny matching future requests after confirming scope and duration.",
            available=can_grant,
            unavailable_reason=self._grant_reason(registered, floor_ok, policy_gate),
            parameters=(
                ActionParameter("resource_pattern", "Resource pattern", True, adapter.resource_pattern if adapter else None),
                ActionParameter("duration_type", "Duration", True, "session"),
                ActionParameter("expires_at", "Expiry (RFC3339, optional)", False, None),
            ),
            consequence=(
                "Creates a standing DENY grant that overrides matching ALLOW grants, never the floor. "
                + _DENY_DURATION_SEMANTICS
            ),
        )
        risk_threshold = PermissionAction(
            action_id="set_risk_threshold",
            title="Set risk threshold",
            description="Set the human-controlled maximum risk class (0-4).",
            available=True,
            unavailable_reason=None,
            parameters=(ActionParameter("risk_threshold", "Risk threshold", True, str(context.project.risk_threshold)),),
            consequence="Higher-risk capabilities will require human attention until Wave 6.3 trusted approval lands.",
        )
        always_human = PermissionAction(
            action_id="set_always_human",
            title="Set always-human namespace",
            description="Add or remove a namespace that always requires a human decision.",
            available=True,
            unavailable_reason=None,
            parameters=(
                ActionParameter("namespace", "Namespace", True, adapter.namespace if adapter else ""),
                ActionParameter("enabled", "Enabled (true/false)", True, "true"),
            ),
            consequence="Matching requests are parked for human review; this does not bypass the floor.",
        )
        exact_approval = PermissionAction(
            action_id="approve_exact_envelope",
            title="Approve exact envelope",
            description="Trusted exact-envelope human approval.",
            available=False,
            unavailable_reason="Trusted exact-envelope approval is assigned to Wave 6.3 and is not implemented.",
            consequence="No authority is granted in Wave 4.1.",
        )
        set_taint = PermissionAction(
            action_id="set_taint_state",
            title="Set runtime taint state",
            description="Runtime taint state is controller-owned.",
            available=False,
            unavailable_reason="Taint state cannot be set from the interface and can never bypass the floor.",
            consequence="No action.",
        )
        return (decline, allow_grant, deny_grant, risk_threshold, always_human, exact_approval, set_taint)

    @staticmethod
    def _grant_reason(registered: bool, floor_ok: bool, policy_gate: bool) -> str | None:
        if not registered:
            return "Capability is not registered in the authoritative runtime registry."
        if not floor_ok:
            return "Floor enforcement prevents grants for this request."
        if not policy_gate:
            return "No authoritative policy decision is available."
        return None

    def parse_parameters(self, action: PermissionAction, parameters: dict[str, Any]) -> dict[str, Any]:
        if not action.available:
            raise PermissionActionError(action.unavailable_reason or "action is unavailable")
        allowed = {item.parameter_id for item in action.parameters}
        unknown = set(parameters) - allowed
        if unknown:
            raise PermissionActionError(f"unknown parameters: {sorted(unknown)}")
        missing = set()
        for item in action.parameters:
            value = parameters.get(item.parameter_id)
            if item.required and (value is None or (isinstance(value, str) and not value.strip())):
                missing.add(item.parameter_id)
        if missing:
            raise PermissionActionError(f"missing required parameters: {sorted(missing)}")
        raw = {key: ("" if value is None else str(value).strip()) for key, value in parameters.items()}
        parsed: dict[str, Any] = dict(raw)
        if "duration_type" in raw:
            duration = raw["duration_type"]
            if duration not in _DURATION_TYPES:
                raise PermissionActionError(f"duration_type must be one of {sorted(_DURATION_TYPES)}")
            expires = raw.get("expires_at", "")
            if duration == "persistent" and not expires:
                raise PermissionActionError("persistent duration requires a valid RFC3339 expires_at")
            if expires:
                parsed["expires_at"] = _parse_timestamp(expires, reject_expired=True)
        if "condition_type" in raw:
            condition = raw["condition_type"]
            if condition:
                if condition not in _CONDITION_TYPES:
                    raise PermissionActionError(f"condition_type must be one of {sorted(_CONDITION_TYPES)}")
                value = raw.get("condition_value", "")
                if condition == "risk_at_most":
                    try:
                        number = int(value)
                    except ValueError as error:
                        raise PermissionActionError("risk_at_most value must be an integer 0-4") from error
                    if not 0 <= number <= 4:
                        raise PermissionActionError("risk_at_most value must be an integer 0-4")
                    parsed["condition_value"] = number
                elif condition == "budget_under":
                    try:
                        number = float(value)
                    except ValueError as error:
                        raise PermissionActionError("budget_under value must be a finite non-negative number") from error
                    if not math.isfinite(number) or number < 0:
                        raise PermissionActionError("budget_under value must be a finite non-negative number")
                    parsed["condition_value"] = number
                elif condition == "before_deadline":
                    parsed["condition_value"] = _parse_timestamp(value, reject_expired=True)
                else:  # taint_clean
                    parsed["condition_value"] = None
            else:
                parsed["condition_value"] = None
        if "risk_threshold" in raw:
            try:
                threshold = int(raw["risk_threshold"])
            except ValueError as error:
                raise PermissionActionError("risk_threshold must be an integer 0-4") from error
            if not 0 <= threshold <= 4:
                raise PermissionActionError("risk_threshold must be an integer 0-4")
            parsed["risk_threshold"] = threshold
        if "namespace" in raw and action.action_id == "set_always_human":
            namespace = raw["namespace"]
            if self.registry is not None and namespace not in self.registry.namespaces():
                raise PermissionActionError(f"namespace is not registered: {namespace}")
        if "enabled" in raw:
            lowered = raw["enabled"].lower()
            if lowered not in {"true", "false", "yes", "no", "1", "0"}:
                raise PermissionActionError("enabled must be true or false")
            parsed["enabled"] = lowered in {"true", "yes", "1"}
        return parsed

    def validate_grant(
        self,
        project: ProjectRecord,
        adapter: CapabilityAdapter,
        *,
        verdict: str,
        resource_pattern: str,
        duration_type: str,
        expires_at: str | None = None,
        condition_type: str | None = None,
        condition_value: Any = None,
    ) -> Grant:
        if verdict not in {"ALLOW", "DENY"}:
            raise PermissionActionError("standing grant verdict must be ALLOW or DENY")
        if not isinstance(resource_pattern, str) or not resource_pattern.strip():
            raise PermissionActionError("resource_pattern is required")
        pattern = resource_pattern.strip()
        if "\\" in pattern or any(ord(char) < 32 for char in pattern):
            raise PermissionActionError("resource_pattern contains a backslash or control character")
        if any(part == ".." for part in pattern.split("/")):
            raise PermissionActionError("resource_pattern must not contain traversal segments")
        if duration_type not in _DURATION_TYPES:
            raise PermissionActionError(f"duration_type must be one of {sorted(_DURATION_TYPES)}")
        if duration_type == "persistent" and not expires_at:
            raise PermissionActionError("persistent duration requires expires_at")
        if expires_at is not None:
            _parse_timestamp(expires_at, reject_expired=True)
        if condition_type is not None and condition_type not in _CONDITION_TYPES:
            raise PermissionActionError(f"condition_type must be one of {sorted(_CONDITION_TYPES)}")
        grant = Grant(
            grant_id=f"grant-{new_event_id()}",
            principal="model",
            verdict=verdict,
            namespace=adapter.namespace,
            resource_pattern=pattern,
            duration_type=duration_type,
            expires_at=expires_at,
            condition_type=condition_type,
            condition_value=condition_value,
            issued_by="human",
        )
        engine = PolicyEngine(Registry())
        decision = engine.evaluate(
            PolicyRequest(
                principal="model",
                capability=adapter,
                resource=pattern,
                args={},
                contract=TaskContract(project.project_id),
                state=PolicyState(
                    now_utc=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
                ),
            ),
            [grant],
            risk_threshold=project.risk_threshold,
        )
        valid_deny = verdict == "DENY" and decision.reason.startswith("explicit DENY grant")
        if decision.verdict == "DENY" and not valid_deny:
            raise PermissionActionError(f"policy engine rejected the proposed grant: {decision.reason}")
        return grant

    def confirmation(self, action: PermissionAction, parameters: dict[str, Any]) -> str:
        parsed = self.parse_parameters(action, parameters)
        lines = [f"{action.title}", action.description, "", "Effective change:"]
        for item in action.parameters:
            value = parsed.get(item.parameter_id, item.default or "")
            lines.append(f"  {item.label}: {value if value not in (None, '') else '(not set)'}")
        lines.extend(["", f"Consequence: {action.consequence}"])
        return "\n".join(lines)

    def decline_event(self, base: ControllerEvent) -> ControllerEvent:
        if base.state not in {"PROPOSED", "ALLOWED", "PARKED"}:
            raise PermissionActionError("only a pending or allowed request can be declined")
        return ControllerEvent(
            event_id=new_event_id(),
            occurred_at_utc=datetime.now(timezone.utc).isoformat(
                timespec="microseconds"
            ).replace("+00:00", "Z"),
            request_id=base.request_id,
            session_id=base.session_id,
            project_id=base.project_id,
            capability=base.capability,
            resource=base.resource,
            arguments=dict(base.arguments),
            state="DENIED",
            reason="Human declined this request; no standing grant created",
            authority_source="human_decision",
            matched_rule_id=None,
            floor_non_overridable=base.floor_non_overridable,
            executed=False,
            execution_outcome=None,
            verification_outcome=None,
            evidence_ref=base.evidence_ref,
            controlled=base.controlled,
        )
