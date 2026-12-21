"""Wave 4.1 native runtime: durable projects, sessions, events, and permissions."""

from __future__ import annotations

import os
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .actions import (
    ActionContext,
    PermissionAction,
    PermissionActionCatalog,
    PermissionActionError,
)
from .events import ControllerEvent, RuntimeEventLog, new_event_id
from .floor import FloorEnforcer, FloorEnvelope, FloorResult, FloorState
from .journal import Journal
from .policy import Grant, PolicyDecision, PolicyEngine, PolicyRequest, PolicyState, TaskContract
from .provider import LocalModelError, LocalModelProvider, ProviderStatus, provider_from_manifest, unconfigured_provider_status
from .manifest import ManifestError, ModelManifest
from .project_store import ProjectRecord, ProjectStore, WorkItem
from .registry import CapabilityAdapter, CapabilityRegistry, Registry
from .session import NativeSession
from .state_store import StateStore
from .types import Proposal


@dataclass(frozen=True)
class CapabilityRequest:
    request_id: str
    capability: str
    resource: str
    arguments: dict[str, Any] | None = None
    principal: str = "model"
    controlled: bool = False


@dataclass(frozen=True)
class EvaluationResult:
    event: ControllerEvent
    adapter: CapabilityAdapter | None
    policy_decision: PolicyDecision | None
    floor_result: FloorResult | None


def _adapter(namespace: str, *, risk: int, egress: bool = False, pattern: str = "/workspace/**") -> CapabilityAdapter:
    if namespace == "fs.write":
        schema: dict[str, Any] = {
            "type": "object",
            "properties": {"content": {"type": "string"}},
            "required": ["content"],
            "additionalProperties": False,
        }
    else:
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
    return CapabilityAdapter(
        namespace=namespace,
        input_schema=schema,
        preconditions=(),
        postconditions=(),
        dry_run=False,
        risk_class=risk,
        reversibility="reversible" if risk < 2 else "irreversible",
        egress=egress,
        resource_pattern=pattern,
    )


def runtime_adapters() -> CapabilityRegistry:
    return CapabilityRegistry(
        [
            _adapter("fs.read", risk=0),
            _adapter("fs.write", risk=1),
            _adapter("fs.delete", risk=2),
            _adapter("net.egress", risk=3, egress=True),
        ]
    )


def _floor_paths() -> tuple[Path, Path]:
    """Prefer the repository checkout, then packaged data installed under sys.prefix."""
    package_root = Path(__file__).resolve().parents[2]
    repo_floor = package_root / "policy" / "floor.json"
    repo_baseline = package_root / ".floor-baseline"
    if repo_floor.is_file() and repo_baseline.is_file():
        return repo_floor, repo_baseline
    packaged_floor = Path(sys.prefix) / "policy" / "floor.json"
    packaged_baseline = Path(sys.prefix) / ".floor-baseline"
    if packaged_floor.is_file() and packaged_baseline.is_file():
        return packaged_floor, packaged_baseline
    return repo_floor, repo_baseline


class NativeRuntime:
    """Controller-governed Wave 4.1 runtime with no model execution authority."""

    def __init__(self, workspace_root: Path | str) -> None:
        self.workspace = Path(workspace_root).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.journal = Journal(self.workspace / "runtime-journal", fsync_policy="always")
        self.registry = runtime_adapters()
        self.known_capabilities = Registry(set(self.registry.namespaces()))
        floor_path, baseline_path = _floor_paths()
        self.floor = FloorEnforcer(
            floor_path=floor_path,
            baseline_path=baseline_path,
            journal=self.journal,
        )
        self.projects = ProjectStore(self.workspace, self.journal)
        self.events = RuntimeEventLog(self.workspace, self.journal)
        self.actions = PermissionActionCatalog(self.registry)
        self._provider_error: str | None = None
        self.provider = self._load_provider()
        self.session: NativeSession | None = None
        self._last_evaluation: EvaluationResult | None = None
        self._pending_confirmation: tuple[str, dict[str, object], tuple[str, str, str, str, str]] | None = None

    def close(self) -> None:
        if self.session is not None:
            self.session.close()
        self.events.close()
        self.projects.close()

    def create_project(self, project_id: str, title: str) -> ProjectRecord:
        return self.projects.create_project(project_id, title)

    def list_projects(self) -> tuple[ProjectRecord, ...]:
        return self.projects.list_projects()

    def open_session(
        self,
        project_query: str,
        *,
        session_id: str | None = None,
    ) -> NativeSession:
        project = self.projects.resolve(project_query)
        if session_id is not None and not any(
            item.session_id == session_id for item in project.sessions
        ):
            raise PermissionActionError(f"session not found in {project.project_id}: {session_id}")
        if self.session is not None and not self.session.closed:
            self.session.close()
            project = self.projects.get(project.project_id)
        self.session = NativeSession(self.projects, project, resume_session_id=session_id)
        self._last_evaluation = None
        self._pending_confirmation = None
        return self.session

    def close_session(self) -> None:
        if self.session is not None:
            self.session.close()
        self.session = None
        self._last_evaluation = None

    def provider_status(self) -> ProviderStatus:
        if self.provider is None:
            if self._provider_error is not None:
                return ProviderStatus(
                    provider_id="unconfigured",
                    model_id="unconfigured",
                    available=False,
                    inference_state="failed",
                    detail=f"invalid local model manifest: {self._provider_error}",
                )
            return unconfigured_provider_status()
        return self.provider.status()

    def propose(self, prompt: str, *, request_id: str) -> Proposal:
        self._ensure_active_session()
        if self.provider is None:
            raise LocalModelError("no local model provider is configured")
        if self.session is None:
            raise LocalModelError("no active session is available")
        project = self.session.project
        proposal = self.provider.propose(
            prompt, request_id=request_id, run_id=project.project_id, principal="model"
        )
        if proposal.proposal_id != request_id:
            raise LocalModelError("model proposal_id does not match the controller request")
        if proposal.run_id != project.project_id:
            raise LocalModelError("model proposal run_id does not match the active project")
        if proposal.principal != "model":
            raise LocalModelError("model proposal principal must be model")
        return proposal

    def _load_provider(self) -> LocalModelProvider | None:
        manifest_path = os.environ.get("MYCELINE_MODEL_MANIFEST")
        if not manifest_path:
            default = self.workspace / "model-manifest.json"
            if not default.is_file():
                return None
            manifest_path = str(default)
        path = Path(manifest_path).expanduser().resolve()
        if not path.is_file():
            self._provider_error = "manifest file not found"
            return None
        try:
            import json
            data = json.loads(path.read_text(encoding="utf-8"))
            manifest = ModelManifest.from_dict(data, base_path=path.parent)
            return provider_from_manifest(manifest)
        except Exception as error:
            self._provider_error = str(error) if isinstance(error, (ManifestError, ValueError)) else type(error).__name__
            return None

    def evaluate_capability(self, request: CapabilityRequest) -> ControllerEvent:
        self._ensure_active_session()
        self._pending_confirmation = None
        project = self.session.project
        arguments = dict(request.arguments or {})
        occurred = _utc_now()
        try:
            adapter = self.registry.resolve(request.capability)
        except Exception:
            adapter = None
        if adapter is None:
            event = ControllerEvent(
                event_id=new_event_id(),
                occurred_at_utc=occurred,
                request_id=request.request_id,
                session_id=self.session.session_id,
                project_id=project.project_id,
                capability=request.capability,
                resource=request.resource,
                arguments=arguments,
                state="DENIED",
                reason="unknown capability",
                authority_source="default_policy",
                floor_non_overridable=False,
                executed=False,
                controlled=request.controlled,
            )
            event = self.events.append(event)
            self._last_evaluation = EvaluationResult(event, None, None, None)
            return event

        current_session = self.session.session_id
        effective_grants = tuple(
            grant
            for grant in project.grants
            if grant.duration_type not in {"session", "this_run"}
            or project.grant_scopes.get(grant.grant_id) == current_session
        )
        policy = PolicyEngine(self.known_capabilities, always_human=project.always_human)
        policy_decision = policy.evaluate(
            PolicyRequest(
                principal=request.principal,
                capability=adapter,
                resource=request.resource,
                args=arguments,
                contract=TaskContract(project.project_id),
                state=PolicyState(now_utc=_utc_now()),
            ),
            effective_grants,
            risk_threshold=project.risk_threshold,
        )
        floor_result = self.floor.evaluate(
            FloorEnvelope(
                proposal_id=request.request_id,
                run_id=project.project_id,
                principal=request.principal,
                capability=request.capability,
                resource=request.resource,
                args=arguments,
                egress=adapter.egress,
            ),
            FloorState(),
        )
        if floor_result.verdict == "VIOLATION":
            state = "DENIED"
            reason = f"floor violation {floor_result.invariant_id}: {floor_result.reason}"
            authority = "floor"
            floor_non_overridable = True
            matched = None
        elif policy_decision.verdict == "DENY":
            state = "DENIED"
            reason = policy_decision.reason
            authority = self._authority(policy_decision)
            floor_non_overridable = False
            matched = policy_decision.matched_rule_id
        elif policy_decision.verdict == "PARK":
            state = "PARKED"
            reason = policy_decision.reason
            authority = self._authority(policy_decision)
            floor_non_overridable = False
            matched = policy_decision.matched_rule_id
        else:
            state = "ALLOWED"
            reason = policy_decision.reason
            authority = self._authority(policy_decision)
            floor_non_overridable = False
            matched = policy_decision.matched_rule_id
        event = ControllerEvent(
            event_id=new_event_id(),
            occurred_at_utc=occurred,
            request_id=request.request_id,
            session_id=self.session.session_id,
            project_id=project.project_id,
            capability=request.capability,
            resource=request.resource,
            arguments=arguments,
            state=state,
            reason=reason,
            authority_source=authority,
            matched_rule_id=matched,
            floor_non_overridable=floor_non_overridable,
            executed=False,
            execution_outcome=None,
            verification_outcome=None,
            controlled=request.controlled,
        )
        event = self.events.append(event)
        if floor_result.verdict != "VIOLATION" and state in {"ALLOWED", "DENIED"} and matched:
            consumed = [grant for grant in project.grants if grant.grant_id == matched]
            if consumed and consumed[0].duration_type == "once":
                remaining = tuple(grant for grant in project.grants if grant.grant_id != consumed[0].grant_id)
                scopes = {key: value for key, value in project.grant_scopes.items() if key != consumed[0].grant_id}
                self.session.project = self.projects.save(
                    _replace_project(project, grants=remaining, grant_scopes=scopes)
                )
        self._last_evaluation = EvaluationResult(event, adapter, policy_decision, floor_result)
        return event

    @staticmethod
    def _authority(decision: PolicyDecision) -> str:
        reason = decision.reason
        if "always_human" in reason:
            return "always_human"
        if "condition" in reason and "failed" in reason:
            return "condition"
        if "risk_class" in reason or "risk_threshold" in reason:
            return "risk_threshold"
        if "tainted state" in reason:
            return "taint_policy"
        if "condition" in reason and "failed" in reason:
            return "condition"
        if decision.matched_rule_id:
            if decision.matched_rule_id.startswith("grant-"):
                return f"grant:{decision.matched_rule_id}"
            return "policy_rule"
        return "default_policy"

    def permission_actions(self) -> tuple[PermissionAction, ...]:
        self._ensure_active_session()
        if self._last_evaluation is None:
            raise PermissionActionError("evaluate a capability before requesting actions")
        project = self.session.project
        event = self._last_evaluation.event
        if event.project_id != project.project_id or event.session_id != self.session.session_id:
            raise PermissionActionError(
                "the last evaluation does not belong to the current project/session; evaluate again"
            )
        context = ActionContext(
            project=project,
            adapter=self._last_evaluation.adapter,
            policy_decision=self._last_evaluation.policy_decision,
            floor_result=self._last_evaluation.floor_result,
            base_state=event.state,
        )
        return self.actions.actions(context)

    def _ensure_active_session(self) -> None:
        if self.session is None:
            raise PermissionActionError("open a native session first")
        if self.session.closed:
            raise PermissionActionError("the active session is closed; reopen or resume a session first")

    def _current_target(self) -> tuple[str, str, str, str, str]:
        self._ensure_active_session()
        if self._last_evaluation is None:
            raise PermissionActionError("evaluate a capability before requesting actions")
        event = self._last_evaluation.event
        return (
            event.project_id or "",
            event.session_id or "",
            event.request_id,
            event.capability,
            event.resource,
        )

    def permission_confirmation(self, action_id: str, parameters: dict[str, object]) -> str:
        self._ensure_active_session()
        if self._last_evaluation is None:
            raise PermissionActionError("evaluate a capability before requesting a confirmation")
        actions = {item.action_id: item for item in self.permission_actions()}
        action = actions.get(action_id)
        if action is None:
            raise PermissionActionError(f"unknown permission action: {action_id}")
        normalized = self.actions.parse_parameters(action, parameters)
        project_id, session_id, request_id, capability, resource = self._current_target()
        target = (
            f"Target request: {request_id}\n"
            f"Capability: {capability}\n"
            f"Resource: {resource}\n"
            f"Project: {project_id} · Session: {session_id}"
        )
        summary = self.actions.confirmation(action, normalized)
        self._pending_confirmation = (action_id, normalized, (project_id, session_id, request_id, capability, resource))
        scope_warning = {
            "decline_request": (
                "Confirm applies this decline to the target request only. "
                "No standing grant or project setting is created."
            ),
            "create_allow_grant": (
                "Confirm records the standing ALLOW grant shown above to durable project state. "
                "It applies to future matching requests, not only to the current request."
            ),
            "create_deny_grant": (
                "Confirm records the standing DENY grant shown above to durable project state. "
                "It applies to future matching requests, not only to the current request."
            ),
            "set_risk_threshold": (
                "Confirm records the risk threshold shown above to durable project-wide settings. "
                "It applies to future matching capability evaluations, not only to the current request."
            ),
            "set_always_human": (
                "Confirm records the always-human setting shown above to durable project-wide settings. "
                "It applies to future matching capability evaluations, not only to the current request."
            ),
        }.get(
            action_id,
            "Confirm records the effective change shown above to durable project state. "
            "It applies to future matching requests, not only to the current request.",
        )
        return (
            f"{target}\n\n{summary}\n\n{scope_warning}\n\n"
            "Confirmation is bound to the previewed target identity and will be rejected if that target changes."
        )

    def apply_permission_action(
        self,
        action_id: str,
        parameters: dict[str, str],
        *,
        confirm: bool = False,
    ) -> ControllerEvent:
        if self.session is None or self._last_evaluation is None:
            raise PermissionActionError("open a session and evaluate a capability first")
        self._ensure_active_session()
        if self._pending_confirmation is None:
            raise PermissionActionError("run a permission preview before confirmation")
        pending_action, pending_parameters, pending_target = self._pending_confirmation
        current_target = self._current_target()
        actions = {item.action_id: item for item in self.permission_actions()}
        action = actions.get(action_id)
        if action is None:
            raise PermissionActionError(f"unknown permission action: {action_id}")
        normalized = self.actions.parse_parameters(action, parameters)
        if pending_action != action_id or pending_parameters != normalized or pending_target != current_target:
            raise PermissionActionError(
                "confirmation target changed; preview the action again for the current request"
            )
        if not confirm:
            raise PermissionActionError(
                "confirmation required:\n" + self.actions.confirmation(action, normalized)
            )
        project = self.session.project
        base = self._last_evaluation.event
        self._pending_confirmation = None
        if action_id == "decline_request":
            event = self.actions.decline_event(base)
            event = self.events.append(event)
            self._last_evaluation = EvaluationResult(
                event,
                self._last_evaluation.adapter,
                self._last_evaluation.policy_decision,
                self._last_evaluation.floor_result,
            )
            return event
        if action_id in {"create_allow_grant", "create_deny_grant"}:
            if self._last_evaluation.adapter is None:
                raise PermissionActionError("capability is not registered")
            verdict = "ALLOW" if action_id == "create_allow_grant" else "DENY"
            condition_type = normalized.get("condition_type") or None
            condition_value = normalized.get("condition_value") if condition_type else None
            grant = self.actions.validate_grant(
                project,
                self._last_evaluation.adapter,
                verdict=verdict,
                resource_pattern=normalized["resource_pattern"],
                duration_type=normalized["duration_type"],
                expires_at=normalized.get("expires_at") or None,
                condition_type=condition_type,
                condition_value=condition_value,
            )
            grants = tuple(item for item in project.grants if item.grant_id != grant.grant_id) + (grant,)
            scopes = dict(project.grant_scopes)
            if grant.duration_type in {"session", "this_run"}:
                scopes[grant.grant_id] = self.session.session_id
            else:
                scopes.pop(grant.grant_id, None)
            self.session.project = self.projects.save(
                _replace_project(project, grants=grants, grant_scopes=scopes)
            )
            event = ControllerEvent(
                event_id=new_event_id(),
                occurred_at_utc=_utc_now(),
                request_id=base.request_id,
                session_id=self.session.session_id,
                project_id=project.project_id,
                capability="permission.grant.create",
                resource=grant.resource_pattern,
                arguments={
                    "namespace": grant.namespace,
                    "verdict": verdict,
                    "resource_pattern": grant.resource_pattern,
                    "duration_type": grant.duration_type,
                    "expires_at": grant.expires_at,
                    "condition_type": grant.condition_type,
                    "condition_value": grant.condition_value,
                    "scope": (
                        f"session:{self.session.session_id}"
                        if grant.duration_type in {"session", "this_run"}
                        else grant.duration_type
                    ),
                    "consequence": action.consequence,
                },
                state="ACCEPTED",
                reason=f"Human confirmed standing {verdict} grant {grant.grant_id}",
                authority_source="human_decision",
                matched_rule_id=grant.grant_id,
                executed=True,
                execution_outcome="standing grant recorded in durable project state",
                verification_outcome=None,
                controlled=base.controlled,
            )
            return self.events.append(event)
        if action_id == "set_risk_threshold":
            threshold = normalized["risk_threshold"]
            self.session.project = self.projects.save(
                _replace_project(project, risk_threshold=threshold)
            )
            return self._settings_event(
                base,
                f"risk threshold set to {threshold}",
                {
                    "setting": "risk_threshold",
                    "value": threshold,
                    "effective_scope": "project",
                    "consequence": action.consequence,
                },
            )
        if action_id == "set_always_human":
            namespace = normalized["namespace"].strip()
            if namespace not in self.registry.namespaces():
                raise PermissionActionError(f"namespace is not registered: {namespace}")
            enabled = bool(normalized.get("enabled", True))
            current = set(project.always_human)
            if enabled:
                current.add(namespace)
            else:
                current.discard(namespace)
            self.session.project = self.projects.save(
                _replace_project(project, always_human=tuple(sorted(current))))
            return self._settings_event(
                base,
                f"always-human {'enabled' if enabled else 'disabled'} for {namespace}",
                {
                    "setting": "always_human",
                    "namespace": namespace,
                    "enabled": enabled,
                    "effective_scope": "project",
                    "consequence": action.consequence,
                },
            )
        raise PermissionActionError(action.unavailable_reason or "action is unavailable")

    def _settings_event(
        self,
        base: ControllerEvent,
        reason: str,
        arguments: dict[str, object],
    ) -> ControllerEvent:
        event = ControllerEvent(
            event_id=new_event_id(),
            occurred_at_utc=_utc_now(),
            request_id=base.request_id,
            session_id=self.session.session_id if self.session else None,
            project_id=base.project_id,
            capability="permission.settings.update",
            resource="runtime-policy-settings",
            arguments=dict(arguments),
            state="ACCEPTED",
            reason=f"Human confirmed {reason}",
            authority_source="human_decision",
            executed=True,
            execution_outcome="durable project settings updated",
            verification_outcome=None,
            controlled=base.controlled,
        )
        return self.events.append(event)

    def _fallback_project(self) -> ProjectRecord:
        if self._last_evaluation is None or self._last_evaluation.event.project_id is None:
            raise PermissionActionError("no authoritative project context")
        return self.projects.get(self._last_evaluation.event.project_id)

    def add_work_item(self, title: str, acceptance_criteria: tuple[str, ...] = ()) -> WorkItem:
        self._ensure_active_session()
        if self.session is None:
            raise PermissionActionError("open a native session before adding work state")
        if not isinstance(title, str) or not title.strip():
            raise PermissionActionError("work item title must be a non-empty string")
        item = WorkItem(
            item_id=f"wi-{uuid.uuid4().hex[:8]}",
            title=title.strip(),
            status="proposed",
            acceptance_criteria=tuple(str(value) for value in acceptance_criteria if str(value).strip()),
        )
        project = self.session.project
        current = project.current_work_item_id or item.item_id
        self.session.project = self.projects.save(
            _replace_project(project, work_items=project.work_items + (item,), current_work_item_id=current)
        )
        return item

    def set_work_item_status(self, item_id: str, status: str) -> WorkItem:
        self._ensure_active_session()
        if self.session is None:
            raise PermissionActionError("open a native session before updating work state")
        if status not in {"proposed", "active", "blocked"}:
            raise PermissionActionError(
                "Wave 4.1 human-managed work state allows only proposed/active/blocked; "
                "verified/accepted/failed require a controller-owned evidence-backed transition"
            )
        project = self.session.project
        updated: list[WorkItem] = []
        found: WorkItem | None = None
        for item in project.work_items:
            if item.item_id == item_id:
                found = WorkItem(item.item_id, item.title, status, item.acceptance_criteria)
                updated.append(found)
            else:
                updated.append(item)
        if found is None:
            raise PermissionActionError(f"work item not found: {item_id}")
        self.session.project = self.projects.save(
            _replace_project(project, work_items=tuple(updated))
        )
        return found

    def set_current_work_item(self, item_id: str) -> None:
        self._ensure_active_session()
        if self.session is None:
            raise PermissionActionError("open a native session before updating work state")
        project = self.session.project
        if not any(item.item_id == item_id for item in project.work_items):
            raise PermissionActionError(f"work item not found: {item_id}")
        self.session.project = self.projects.save(
            _replace_project(project, current_work_item_id=item_id)
        )

    def recent_events(self, limit: int = 100, *, project_id: str | None = None) -> tuple[ControllerEvent, ...]:
        return self.events.list_events(limit=limit, project_id=project_id)


def _utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _replace_project(record: ProjectRecord, **changes: Any) -> ProjectRecord:
    from dataclasses import replace

    return replace(record, **changes)
