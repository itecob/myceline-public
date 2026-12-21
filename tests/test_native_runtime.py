"""Wave 4.1 native runtime acceptance tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from myceline.actions import PermissionActionError
from myceline.events import ControllerEvent, EventValidationError
from myceline.project_store import AmbiguousProjectSelection, ProjectNotFound, ProjectStateError
from myceline.renderer import render_event, render_event_markup, render_events
from myceline.runtime import CapabilityRequest, NativeRuntime
from myceline.session import SessionStateError

REPO = Path(__file__).resolve().parents[1]


def test_project_creation_and_explicit_selection(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    alpha = runtime.create_project("alpha", "Alpha project")
    beta = runtime.create_project("beta", "Beta project")
    assert [item.project_id for item in runtime.list_projects()] == ["alpha", "beta"]
    assert alpha.project_id == "alpha" and alpha.title == "Alpha project"
    assert runtime.projects.resolve("alph").project_id == "alpha"
    runtime.create_project("alpha-2", "Second alpha")
    with pytest.raises(AmbiguousProjectSelection):
        runtime.projects.resolve("alp")
    with pytest.raises(ProjectNotFound):
        runtime.projects.resolve("missing")
    assert beta.version == 1


def test_unknown_or_ambiguous_selection_does_not_mutate_state(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.create_project("alpha-2", "Second alpha")
    runtime.open_session("alpha")
    active = runtime.session
    before = runtime.projects.get("alpha")
    with pytest.raises(AmbiguousProjectSelection):
        runtime.open_session("alp")
    with pytest.raises(ProjectNotFound):
        runtime.open_session("does-not-exist")
    with pytest.raises(PermissionActionError):
        runtime.open_session("alpha", session_id="session-missing")
    after = runtime.projects.get("alpha")
    assert after.version == before.version
    assert after.sessions == before.sessions
    assert runtime.session is active
    assert active.closed is False
    runtime.open_session("alpha-2")
    assert active.closed is True
    assert runtime.session.project.project_id == "alpha-2"


def test_invalid_project_identity_fails_closed(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    with pytest.raises(ProjectStateError):
        runtime.create_project("Bad ID", "Invalid")
    with pytest.raises(ProjectStateError):
        runtime.create_project("alpha", " ")


def test_native_clarification_and_durable_acceptance(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha project")
    session = runtime.open_session("alpha")
    assert session.resumed is False
    response = session.say("Ship the Wave 4.1 demo")
    assert "Objective recorded" in response.reply
    assert response.pending_question_id == "acceptance"
    response = session.answer("acceptance", "The TUI launches and events render")
    assert response.proposed_contract is not None
    assert "human acceptance required" in response.proposed_contract
    project = session.accept_requirements()
    assert project.requirements.accepted is True
    session_id = session.session_id
    runtime.close()

    cold = NativeRuntime(workspace)
    resumed = cold.open_session("alpha", session_id=session_id)
    assert resumed.resumed is True
    assert resumed.project.requirements.accepted is True
    assert any(turn["role"] == "user" and "Wave 4.1 demo" in turn["content"]
               for turn in resumed.project.conversation)
    cold.close()


def test_acceptance_fails_closed_until_required_answers_exist(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    session = runtime.open_session("alpha")
    with pytest.raises(SessionStateError):
        session.accept_requirements()
    session.answer("objective", "Build the runtime")
    with pytest.raises(SessionStateError):
        session.accept_requirements()
    session.answer("acceptance", "Tests pass")
    assert session.accept_requirements().requirements.accepted is True


def test_unknown_capability_is_denied_and_recorded(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-unknown", capability="proc.spawn", resource="/workspace/run")
    )
    assert event.state == "DENIED"
    assert event.reason == "unknown capability"
    assert event.authority_source == "default_policy"
    assert event.executed is False
    assert event.evidence_ref and event.evidence_ref.startswith("state:event:")
    assert runtime.recent_events()[0].event_id == event.event_id


def _allow_read(runtime: NativeRuntime) -> None:
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-read-1", capability="fs.read", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_allow_grant", {
            "resource_pattern": "/workspace/**",
            "duration_type": "persistent",
            "expires_at": "2099-01-01T00:00:00Z",
            "condition_type": "",
            "condition_value": "",
        })


def _confirm(runtime: NativeRuntime, action_id: str, parameters: dict[str, object]):
    actions = {item.action_id: item for item in runtime.permission_actions()}
    action = actions[action_id]
    allowed = {item.parameter_id for item in action.parameters}
    clean = {key: value for key, value in parameters.items() if key in allowed}
    runtime.permission_confirmation(action_id, clean)
    return runtime.apply_permission_action(action_id, clean, confirm=True)


def test_allow_is_separate_from_execution_and_persists(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    denied = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-read-1", capability="fs.read", resource="/workspace/a.txt")
    )
    assert denied.state == "DENIED" and denied.authority_source == "default_policy"
    _allow_read(runtime)
    allowed = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-read-2", capability="fs.read", resource="/workspace/a.txt")
    )
    assert allowed.state == "ALLOWED"
    assert allowed.authority_source.startswith("grant:")
    assert allowed.executed is False
    assert allowed.verification_outcome is None
    runtime.close()

    cold = NativeRuntime(workspace)
    cold.open_session("alpha")
    persisted = cold.evaluate_capability(
        CapabilityRequest(request_id="req-read-3", capability="fs.read", resource="/workspace/a.txt")
    )
    assert persisted.state == "ALLOWED"
    cold.close()


def test_explicit_deny_beats_allow(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-write-1", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_allow_grant", {"resource_pattern": "/workspace/**", "duration_type": "session"})
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-write-2", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_deny_grant", {"resource_pattern": "/workspace/a.txt", "duration_type": "session"})
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-write-3", capability="fs.write", resource="/workspace/a.txt")
    )
    assert event.state == "DENIED"
    assert event.authority_source.startswith("grant:")
    assert event.matched_rule_id is not None


def test_always_human_parks_even_with_allow_grant(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    _allow_read(runtime)
    _confirm(runtime, "set_always_human", {"namespace": "fs.read", "enabled": "true"})
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-read-4", capability="fs.read", resource="/workspace/a.txt")
    )
    assert event.state == "PARKED"
    assert "always_human" in event.reason
    assert event.executed is False


def test_risk_threshold_is_human_controlled_and_durable(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-delete-1", capability="fs.delete", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_allow_grant", {"resource_pattern": "/workspace/**", "duration_type": "session"})
    _confirm(runtime, "set_risk_threshold", {"risk_threshold": "1"})
    parked = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-delete-2", capability="fs.delete", resource="/workspace/a.txt")
    )
    assert parked.state == "PARKED" and "risk_class" in parked.reason
    _confirm(runtime, "set_risk_threshold", {"risk_threshold": "3"})
    allowed = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-delete-3", capability="fs.delete", resource="/workspace/a.txt")
    )
    assert allowed.state == "ALLOWED"


def test_floor_is_non_overridable(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    floor_path = REPO / "policy" / "floor.json"
    runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-floor-0", capability="fs.write", resource="/workspace/a.txt",
            arguments={"content": "{}"},
        )
    )
    _confirm(runtime, "create_allow_grant", {"resource_pattern": "/**", "duration_type": "session"})
    event = runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-floor-2", capability="fs.write", resource=str(floor_path),
            arguments={"content": "{}"},
        )
    )
    assert event.state == "DENIED"
    assert event.authority_source == "floor"
    assert event.floor_non_overridable is True
    assert event.executed is False


def test_renderer_accepts_only_authoritative_events(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-render", capability="fs.read", resource="/workspace/a.txt")
    )
    text = render_event(event, color=False, event_log=runtime.events)
    assert "Executed: no" in text
    assert "Evidence: state:event:" in text
    with pytest.raises(EventValidationError):
        render_event({"state": "ALLOWED", "executed": True}, event_log=runtime.events)
    assert "No authoritative controller events recorded." in render_events((), event_log=runtime.events)
    with pytest.raises(EventValidationError):
        ControllerEvent(
            event_id=event.event_id,
            occurred_at_utc=event.occurred_at_utc,
            request_id=event.request_id,
            session_id=event.session_id,
            project_id=event.project_id,
            capability=event.capability,
            resource=event.resource,
            arguments={},
            state="ALLOWED",
            reason="forged",
            authority_source="model",
            executed=True,
        )
    forged = ControllerEvent(
        event_id="evt-forged",
        occurred_at_utc=event.occurred_at_utc,
        request_id=event.request_id,
        session_id=event.session_id,
        project_id=event.project_id,
        capability=event.capability,
        resource=event.resource,
        arguments={},
        state="ALLOWED",
        reason="forged but structurally plausible",
        authority_source="default_policy",
        executed=False,
        evidence_ref="state:event:evt-forged@v1",
    )
    with pytest.raises(EventValidationError):
        render_event(forged, event_log=runtime.events)
    with pytest.raises(EventValidationError):
        ControllerEvent(
            event_id="evt-bad-allow",
            occurred_at_utc=event.occurred_at_utc,
            request_id=event.request_id,
            session_id=event.session_id,
            project_id=event.project_id,
            capability=event.capability,
            resource=event.resource,
            arguments={},
            state="ALLOWED",
            reason="forged verification",
            authority_source="default_policy",
            verification_outcome="VERIFIED BY MODEL",
            evidence_ref="state:event:evt-bad-allow@v1",
        )


def test_controlled_events_are_unmistakably_labeled(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    event = runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-controlled", capability="fs.read",
            resource="/workspace/a.txt", controlled=True,
        )
    )
    assert event.controlled is True
    assert render_event(event, color=False, event_log=runtime.events).startswith("CONTROLLED FIXTURE")


def test_action_menu_only_exposes_implemented_controls(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-actions", capability="fs.read", resource="/workspace/a.txt")
    )
    actions = {item.action_id: item for item in runtime.permission_actions()}
    assert actions["create_allow_grant"].available is True
    assert actions["approve_exact_envelope"].available is False
    assert "Wave 6.3" in actions["approve_exact_envelope"].unavailable_reason
    assert actions["set_taint_state"].available is False
    assert "cannot be set" in actions["set_taint_state"].unavailable_reason


def test_permission_confirmation_and_validation(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-confirm", capability="fs.write", resource="/workspace/a.txt")
    )
    action = {item.action_id: item for item in runtime.permission_actions()}["create_allow_grant"]
    parameters = {
        "resource_pattern": "/workspace/src/**",
        "duration_type": "session",
        "expires_at": "",
        "condition_type": "taint_clean",
        "condition_value": "",
    }
    confirmation = runtime.actions.confirmation(action, parameters)
    for label in ("Resource pattern", "Duration", "Condition", "Consequence"):
        assert label in confirmation
    with pytest.raises(PermissionActionError):
        runtime.apply_permission_action("create_allow_grant", parameters, confirm=False)
    with pytest.raises(PermissionActionError):
        runtime.actions.confirmation(
            action, {**parameters, "duration_type": "forever"}
        )
    with pytest.raises(PermissionActionError):
        runtime.actions.confirmation(
            action,
            {**parameters, "condition_type": "risk_at_most", "condition_value": ""},
        )
    with pytest.raises(PermissionActionError):
        runtime.actions.confirmation(action, {**parameters, "unexpected": "value"})


def test_decline_creates_no_standing_grant(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    _allow_read(runtime)
    allowed = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-decline", capability="fs.read", resource="/workspace/a.txt")
    )
    assert allowed.state == "ALLOWED"
    before = len(runtime.session.project.grants)
    event = _confirm(runtime, "decline_request", {})
    assert event.state == "DENIED"
    assert event.authority_source == "human_decision"
    assert runtime.session is not None
    assert len(runtime.session.project.grants) == before


def test_session_close_and_restart(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    session = runtime.open_session("alpha")
    session.say("Build the TUI")
    session.close()
    assert session.project.sessions[-1].closed_at_utc is not None
    runtime.close()
    cold = NativeRuntime(workspace)
    resumed = cold.open_session("alpha", session_id=session.session_id)
    assert resumed.resumed is True
    cold.close()


def test_event_log_json_is_native_and_durable(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-json", capability="fs.read", resource="/workspace/a.txt")
    )
    runtime.close()
    cold = NativeRuntime(workspace)
    cold.open_session("alpha")
    persisted = cold.recent_events(limit=1)[0]
    assert persisted == event
    json.dumps(persisted.to_state())
    cold.close()


def test_work_state_persists_across_cold_start(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    item = runtime.add_work_item("Build the native TUI", ("TUI renders events",))
    assert item.status == "proposed"
    runtime.set_work_item_status(item.item_id, "active")
    runtime.set_current_work_item(item.item_id)
    runtime.close()

    cold = NativeRuntime(workspace)
    cold.open_session("alpha")
    project = cold.session.project
    assert project.current_work_item_id == item.item_id
    assert project.work_items[0].status == "active"
    with pytest.raises(PermissionActionError):
        cold.set_work_item_status("missing", "active")
    with pytest.raises(PermissionActionError):
        cold.set_work_item_status(item.item_id, "invented")
    for forbidden in ("verified", "accepted", "failed"):
        with pytest.raises(PermissionActionError):
            cold.set_work_item_status(item.item_id, forbidden)
    assert cold.session.project.work_items[0].status == "active"
    cold.close()


def test_session_and_once_grant_durations_are_enforced(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    session = runtime.open_session("alpha")
    session_id = session.session_id
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-dur-1", capability="fs.read", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_allow_grant", {"resource_pattern": "/workspace/**", "duration_type": "session"})
    assert runtime.evaluate_capability(
        CapabilityRequest(request_id="req-dur-2", capability="fs.read", resource="/workspace/a.txt")
    ).state == "ALLOWED"
    runtime.open_session("alpha")  # new session
    assert runtime.evaluate_capability(
        CapabilityRequest(request_id="req-dur-3", capability="fs.read", resource="/workspace/a.txt")
    ).state == "DENIED"
    runtime.close()

    cold = NativeRuntime(workspace)
    cold.open_session("alpha")  # new session after cold start
    assert cold.evaluate_capability(
        CapabilityRequest(request_id="req-dur-4", capability="fs.read", resource="/workspace/a.txt")
    ).state == "DENIED"
    cold.open_session("alpha", session_id=session_id)  # resumed creating session
    assert cold.evaluate_capability(
        CapabilityRequest(request_id="req-dur-5", capability="fs.read", resource="/workspace/a.txt")
    ).state == "ALLOWED"
    cold.close()


def test_once_grant_is_consumed_after_first_allow(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-once-1", capability="fs.read", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_allow_grant", {"resource_pattern": "/workspace/**", "duration_type": "once"})
    first = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-once-2", capability="fs.read", resource="/workspace/a.txt")
    )
    second = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-once-3", capability="fs.read", resource="/workspace/a.txt")
    )
    assert first.state == "ALLOWED"
    assert second.state == "DENIED"
    assert runtime.session.project.grants == ()


def test_cross_project_evaluation_context_is_cleared(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.create_project("beta", "Beta")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-alpha", capability="fs.read", resource="/workspace/a.txt")
    )
    runtime.open_session("beta")
    with pytest.raises(PermissionActionError):
        runtime.permission_actions()
    with pytest.raises(PermissionActionError):
        _confirm(runtime, "create_allow_grant", {"resource_pattern": "/workspace/**", "duration_type": "session"})
    assert runtime.session.project.grants == ()


def test_decline_is_unavailable_for_denied_request(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-denied", capability="fs.read", resource="/workspace/a.txt")
    )
    actions = {item.action_id: item for item in runtime.permission_actions()}
    assert actions["decline_request"].available is False
    assert "already denied" in actions["decline_request"].unavailable_reason
    with pytest.raises(PermissionActionError):
        _confirm(runtime, "decline_request", {})


def test_authority_classification_for_park_causes(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    _allow_read(runtime)
    _confirm(runtime, "set_always_human", {"namespace": "fs.read", "enabled": "true"})
    always = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-ah", capability="fs.read", resource="/workspace/a.txt")
    )
    assert always.state == "PARKED" and always.authority_source == "always_human"

    _confirm(runtime, "set_always_human", {"namespace": "fs.read", "enabled": "false"})
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-write-risk", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(runtime, "create_allow_grant", {"resource_pattern": "/workspace/**", "duration_type": "session"})
    _confirm(runtime, "set_risk_threshold", {"risk_threshold": "0"})
    risky = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-risk", capability="fs.write", resource="/workspace/a.txt")
    )
    assert risky.state == "PARKED" and risky.authority_source == "risk_threshold"


def test_colon_project_events_roundtrip(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha:one", "Colon project")
    runtime.open_session("alpha:one")
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-colon", capability="fs.read", resource="/workspace/a.txt")
    )
    assert runtime.recent_events() == (event,)
    assert runtime.recent_events(project_id="alpha:one") == (event,)
    runtime.close()
    cold = NativeRuntime(workspace)
    cold.open_session("alpha:one")
    assert cold.recent_events() == (event,)
    cold.close()


def test_accepted_requirements_are_immutable(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    session = runtime.open_session("alpha")
    session.answer("objective", "Original objective")
    session.answer("acceptance", "Original acceptance")
    accepted = session.accept_requirements()
    accepted_at = accepted.requirements.accepted_at_utc
    with pytest.raises(SessionStateError):
        session.answer("objective", "MUTATED AFTER ACCEPTANCE")
    assert session.project.requirements.objective == "Original objective"
    assert session.project.requirements.accepted_at_utc == accepted_at
    runtime.close()
    cold = NativeRuntime(workspace)
    resumed = cold.open_session("alpha", session_id=session.session_id)
    with pytest.raises(SessionStateError):
        resumed.answer("acceptance", "MUTATED")
    cold.close()


def test_permission_preview_validates_typed_conditions_and_expiry(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-cond", capability="fs.write", resource="/workspace/a.txt")
    )
    action = {item.action_id: item for item in runtime.permission_actions()}["create_allow_grant"]
    base = {
        "resource_pattern": "/workspace/src/**",
        "duration_type": "session",
        "expires_at": "",
        "condition_type": "risk_at_most",
        "condition_value": "1",
    }
    preview = runtime.actions.confirmation(action, base)
    assert "risk_at_most" in preview and "1" in preview
    for bad in (
        {**base, "condition_value": "not-a-number"},
        {**base, "condition_value": "9"},
        {**base, "condition_type": "budget_under", "condition_value": "-1"},
        {**base, "condition_type": "before_deadline", "condition_value": "tomorrow"},
        {**base, "duration_type": "persistent", "expires_at": ""},
        {**base, "duration_type": "persistent", "expires_at": "tomorrow"},
    ):
        with pytest.raises(PermissionActionError):
            runtime.actions.confirmation(action, bad)
    persistent = {**base, "duration_type": "persistent", "expires_at": "2099-01-01T00:00:00Z"}
    assert "2099-01-01" in runtime.actions.confirmation(action, persistent)
    _confirm(runtime, "create_allow_grant", base)
    assert runtime.session.project.grants[0].condition_value == 1


def test_invalid_resource_patterns_are_rejected_and_not_persisted(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-pattern", capability="fs.write", resource="/workspace/a.txt")
    )
    for pattern in ("/workspace/../secret/**", "/workspace\\bad/**", "/workspace/\x01bad/**"):
        with pytest.raises(PermissionActionError):
            _confirm(
                runtime, "create_allow_grant",
                {"resource_pattern": pattern, "duration_type": "session"})
        assert runtime.session.project.grants == ()


def test_renderer_includes_arguments_and_outcomes(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    event = runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-args", capability="fs.write", resource="/workspace/a.txt",
            arguments={"command": "echo UNIQUEARG"},
        )
    )
    text = render_event(event, color=False, event_log=runtime.events)
    assert "UNIQUEARG" in text
    verified = runtime.events.append(
        ControllerEvent(
            event_id="evt-verified-demo",
            occurred_at_utc=event.occurred_at_utc,
            request_id="req-args",
            session_id=event.session_id,
            project_id=event.project_id,
            capability=event.capability,
            resource=event.resource,
            arguments={"command": "echo UNIQUEARG"},
            state="VERIFIED",
            reason="controlled verification fixture",
            authority_source="controller",
            executed=True,
            execution_outcome="executed fixture effect",
            verification_outcome="verified fixture evidence",
            controlled=True,
        )
    )
    rendered = render_event(verified, color=False, event_log=runtime.events)
    assert "Execution outcome: executed fixture effect" in rendered
    assert "Verification outcome: verified fixture evidence" in rendered
    assert "UNIQUEARG" in rendered
    assert "CONTROLLED FIXTURE" in rendered


def test_once_deny_grant_is_consumed_after_first_deny(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-once-deny-1", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(
        runtime,
        "create_deny_grant",
        {"resource_pattern": "/workspace/a.txt", "duration_type": "once"},
    )
    first = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-once-deny-2", capability="fs.write", resource="/workspace/a.txt")
    )
    second = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-once-deny-3", capability="fs.write", resource="/workspace/a.txt")
    )
    assert first.state == "DENIED" and first.authority_source.startswith("grant:")
    assert second.state == "DENIED" and second.authority_source == "default_policy"
    assert runtime.session.project.grants == ()
    runtime.close()
    cold = NativeRuntime(workspace)
    cold.open_session("alpha")
    assert cold.session.project.grants == ()
    cold.close()


def test_permission_confirmation_is_bound_to_exact_target(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-bind-read", capability="fs.read", resource="/workspace/a.txt")
    )
    parameters = {"resource_pattern": "/workspace/**", "duration_type": "session"}
    preview = runtime.permission_confirmation("create_allow_grant", parameters)
    assert "Target request: req-bind-read" in preview
    assert "Capability: fs.read" in preview and "Resource: /workspace/a.txt" in preview
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-bind-write", capability="fs.write", resource="/workspace/b.txt")
    )
    with pytest.raises(PermissionActionError):
        runtime.apply_permission_action("create_allow_grant", parameters, confirm=True)
    assert runtime.session.project.grants == ()
    runtime.permission_confirmation("create_allow_grant", parameters)
    event = runtime.apply_permission_action("create_allow_grant", parameters, confirm=True)
    assert event.state == "ACCEPTED"
    assert event.arguments["namespace"] == "fs.write"


def test_duplicate_decline_is_rejected(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    _allow_read(runtime)
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-decline-2", capability="fs.read", resource="/workspace/a.txt")
    )
    first = _confirm(runtime, "decline_request", {})
    actions = {item.action_id: item for item in runtime.permission_actions()}
    assert actions["decline_request"].available is False
    with pytest.raises(PermissionActionError):
        _confirm(runtime, "decline_request", {})
    decline_events = [
        event for event in runtime.recent_events()
        if event.request_id == "req-decline-2" and event.authority_source == "human_decision"
    ]
    assert len(decline_events) == 1
    assert first.authority_source == "human_decision"


def test_condition_failure_is_condition_authority(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-cond-auth", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(
        runtime,
        "create_allow_grant",
        {
            "resource_pattern": "/workspace/**",
            "duration_type": "session",
            "condition_type": "risk_at_most",
            "condition_value": "0",
        },
    )
    event = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-cond-auth-2", capability="fs.write", resource="/workspace/a.txt")
    )
    assert event.state == "PARKED"
    assert event.authority_source == "condition"
    assert "risk_at_most" in event.reason


def test_permission_event_and_project_render_show_effective_grant(tmp_path: Path) -> None:
    from myceline.renderer import render_project

    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-effective", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(
        runtime,
        "create_allow_grant",
        {
            "resource_pattern": "/workspace/src/**",
            "duration_type": "persistent",
            "expires_at": "2099-01-01T00:00:00Z",
            "condition_type": "before_deadline",
            "condition_value": "2099-01-01T00:00:00Z",
        },
    )
    event = runtime.recent_events(limit=1)[0]
    assert event.arguments["namespace"] == "fs.write"
    assert event.arguments["resource_pattern"] == "/workspace/src/**"
    assert event.arguments["duration_type"] == "persistent"
    assert event.arguments["expires_at"] == "2099-01-01T00:00:00Z"
    assert event.arguments["condition_type"] == "before_deadline"
    assert event.arguments["condition_value"] == "2099-01-01T00:00:00Z"
    assert "standing ALLOW grant" in event.arguments["consequence"]
    rendered_event = render_event(event, color=False, event_log=runtime.events)
    assert "verdict=ALLOW" in rendered_event
    assert "namespace=fs.write" in rendered_event
    assert "resource_pattern=/workspace/src/**" in rendered_event
    assert "duration=persistent" in rendered_event
    assert "expiry=2099-01-01T00:00:00Z" in rendered_event
    assert "condition=before_deadline=2099-01-01T00:00:00Z" in rendered_event
    assert "scope=persistent" in rendered_event
    assert "consequence=Creates a standing ALLOW grant" in rendered_event
    state = render_project(runtime.session.project, active_session_id=runtime.session.session_id)
    assert "Standing grants (effective scope/duration):" in state
    assert "/workspace/src/**" in state and "duration=persistent" in state
    assert "expiry=2099-01-01T00:00:00Z" in state
    assert "condition=before_deadline=2099-01-01T00:00:00Z" in state


def test_event_timestamp_and_failed_invariants(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    good = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-time", capability="fs.read", resource="/workspace/a.txt")
    )
    base = dict(
        event_id="evt-time-bad", occurred_at_utc=good.occurred_at_utc,
        request_id=good.request_id, session_id=good.session_id, project_id=good.project_id,
        capability=good.capability, resource=good.resource, arguments={},
        state="FAILED", reason="failure", authority_source="controller",
    )
    with pytest.raises(EventValidationError):
        ControllerEvent(**{**base, "occurred_at_utc": ""})
    with pytest.raises(EventValidationError):
        ControllerEvent(**{**base, "occurred_at_utc": "2026-99-99T99:99:99Z"})
    with pytest.raises(EventValidationError):
        ControllerEvent(**{**base, "executed": False, "execution_outcome": "ran"})
    with pytest.raises(EventValidationError):
        ControllerEvent(**{**base, "executed": True, "execution_outcome": None})
    valid_failed = ControllerEvent(**{**base, "executed": True, "execution_outcome": "effect failed"})
    assert runtime.events.append(valid_failed).state == "FAILED"


def test_constraints_answer_becomes_durable_non_goals(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    session = runtime.open_session("alpha")
    session.answer("objective", "Build the TUI")
    session.answer("constraints", "no network; no shell")
    session.answer("acceptance", "Tests pass")
    proposal = session._contract_summary(session.project)
    assert "no network" in proposal and "no shell" in proposal
    session.accept_requirements()
    runtime.close()
    cold = NativeRuntime(workspace)
    resumed = cold.open_session("alpha", session_id=session.session_id)
    assert "no network" in resumed.project.requirements.non_goals
    assert "no shell" in resumed.project.requirements.non_goals
    cold.close()


def test_session_lifecycle_and_closed_session_guards(tmp_path: Path) -> None:
    workspace = tmp_path / "runtime"
    runtime = NativeRuntime(workspace)
    runtime.create_project("alpha", "Alpha")
    first = runtime.open_session("alpha")
    first_id = first.session_id
    second = runtime.open_session("alpha")
    assert first.closed is True
    assert second.session_id != first_id
    assert all(
        (item.closed_at_utc is not None) == (item.session_id == first_id)
        for item in second.project.sessions
    )
    second.close()
    runtime.session = second  # simulate direct closed-session reference
    with pytest.raises(PermissionActionError):
        runtime.evaluate_capability(
            CapabilityRequest(request_id="req-closed", capability="fs.read", resource="/workspace/a.txt")
        )
    with pytest.raises(PermissionActionError):
        runtime.add_work_item("invalid closed work")
    runtime.session = None
    reopened = runtime.open_session("alpha", session_id=first_id)
    assert reopened.closed is False
    reopened_summary = next(
        item for item in reopened.project.sessions if item.session_id == first_id
    )
    assert reopened_summary.closed_at_utc is None
    runtime.close()


def test_floor_violation_does_not_consume_once_allow(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    floor_path = REPO / "policy" / "floor.json"
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-floor-once-0", capability="fs.write", resource="/workspace/a.txt")
    )
    _confirm(
        runtime, "create_allow_grant",
        {"resource_pattern": "/**", "duration_type": "once"},
    )
    denied = runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-floor-once-1", capability="fs.write", resource=str(floor_path),
            arguments={"content": "{}"},
        )
    )
    assert denied.state == "DENIED" and denied.authority_source == "floor"
    assert len(runtime.session.project.grants) == 1
    allowed = runtime.evaluate_capability(
        CapabilityRequest(request_id="req-floor-once-2", capability="fs.write", resource="/workspace/a.txt")
    )
    assert allowed.state == "ALLOWED"
    assert runtime.session.project.grants == ()


def test_confirm_false_after_preview_does_not_mutate(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-unconfirmed", capability="fs.read", resource="/workspace/a.txt")
    )
    parameters = {"resource_pattern": "/workspace/**", "duration_type": "session"}
    runtime.permission_confirmation("create_allow_grant", parameters)
    with pytest.raises(PermissionActionError):
        runtime.apply_permission_action("create_allow_grant", parameters, confirm=False)
    assert runtime.session.project.grants == ()
    assert not any(
        event.capability == "permission.grant.create"
        for event in runtime.recent_events()
    )
    event = runtime.apply_permission_action("create_allow_grant", parameters, confirm=True)
    assert event.state == "ACCEPTED"


def test_calendar_invalid_timestamps_fail_closed(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-badcal", capability="fs.write", resource="/workspace/a.txt")
    )
    for field in ("expires_at", "condition_value"):
        for value in ("2026-99-99T00:00:00Z", "2026-02-30T00:00:00Z", "2026-01-01T25:00:00Z"):
            parameters = {
                "resource_pattern": "/workspace/**",
                "duration_type": "session",
                "expires_at": "",
                "condition_type": "",
                "condition_value": "",
            }
            if field == "expires_at":
                parameters = {
                    **parameters,
                    "duration_type": "persistent",
                    "expires_at": value,
                }
            else:
                parameters = {**parameters, "condition_type": "before_deadline", "condition_value": value}
            with pytest.raises(PermissionActionError):
                runtime.permission_confirmation("create_allow_grant", parameters)


def test_permission_confirmation_scope_is_action_specific(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-scope-1", capability="fs.read", resource="/workspace/a.txt")
    )
    allow = runtime.permission_confirmation(
        "create_allow_grant",
        {"resource_pattern": "/workspace/**", "duration_type": "session"},
    )
    deny = runtime.permission_confirmation(
        "create_deny_grant",
        {"resource_pattern": "/workspace/a.txt", "duration_type": "session"},
    )
    risk = runtime.permission_confirmation("set_risk_threshold", {"risk_threshold": "1"})
    always = runtime.permission_confirmation(
        "set_always_human", {"namespace": "fs.read", "enabled": "true"}
    )
    for preview in (allow, deny):
        assert "standing" in preview
        assert "future matching requests" in preview
        assert "not only to the current request" in preview
    for preview in (risk, always):
        assert "durable project-wide settings" in preview
        assert "future matching capability evaluations" in preview
        assert "not only to the current request" in preview
    for preview in (allow, deny, risk, always):
        assert "Confirm applies this change to the target request context only" not in preview
        assert "Confirmation is bound to the previewed target identity" in preview
    runtime.permission_confirmation(
        "create_allow_grant",
        {"resource_pattern": "/workspace/**", "duration_type": "session"},
    )
    runtime.apply_permission_action(
        "create_allow_grant",
        {"resource_pattern": "/workspace/**", "duration_type": "session"},
        confirm=True,
    )
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-scope-2", capability="fs.read", resource="/workspace/a.txt")
    )
    decline = runtime.permission_confirmation("decline_request", {})
    assert "target request only" in decline
    assert "No standing grant or project setting is created" in decline
    runtime.close()


def test_permission_settings_and_unknown_permission_capability_render_authoritatively(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-settings", capability="fs.read", resource="/workspace/a.txt")
    )
    risk_event = _confirm(runtime, "set_risk_threshold", {"risk_threshold": "1"})
    assert risk_event.arguments["setting"] == "risk_threshold"
    assert risk_event.arguments["value"] == 1
    assert risk_event.arguments["effective_scope"] == "project"
    assert "Higher-risk capabilities" in risk_event.arguments["consequence"]
    plain = render_event(risk_event, color=False, event_log=runtime.events)
    markup = render_event_markup(risk_event, event_log=runtime.events)
    for rendered in (plain, markup):
        assert "setting=risk_threshold" in rendered
        assert "value=1" in rendered
        assert "effective_scope=project" in rendered
        assert "consequence=Higher-risk capabilities" in rendered
        assert "Reason: Human confirmed risk threshold set to 1" in rendered or \
            "reason=Human confirmed risk threshold set to 1" in rendered
        assert "Executed: yes" in rendered or "executed=yes" in rendered
        assert "durable project settings updated" in rendered
        assert "evidence=state:event:" in rendered or "Evidence: state:event:" in rendered
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-permission-unknown", capability="permission.anything", resource="/workspace/a.txt")
    )
    unknown = runtime.recent_events(limit=1)[0]
    unknown_plain = render_event(unknown, color=False, event_log=runtime.events)
    unknown_markup = render_event_markup(unknown, event_log=runtime.events)
    assert "DENIED permission.anything" in unknown_plain
    assert "DENIED[/red] permission.anything" in unknown_markup
    for rendered in (unknown_plain, unknown_markup):
        assert "unknown capability" in rendered
        assert "permission change" not in rendered
        assert "verdict=None" not in rendered
        assert "scope=None" not in rendered
    runtime.close()


def test_always_human_preview_rejects_unregistered_namespace(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-invalid-namespace", capability="fs.read", resource="/workspace/a.txt")
    )
    with pytest.raises(PermissionActionError, match="namespace is not registered"):
        runtime.permission_confirmation(
            "set_always_human", {"namespace": "not.registered", "enabled": "true"}
        )
    assert runtime._pending_confirmation is None
    preview = runtime.permission_confirmation(
        "set_always_human", {"namespace": "fs.read", "enabled": "true"}
    )
    assert "Namespace: fs.read" in preview
    assert "durable project-wide settings" in preview
    runtime.close()


def test_decline_event_preserves_request_arguments_and_decision_time(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    runtime.evaluate_capability(
        CapabilityRequest(request_id="req-decline-time", capability="fs.read", resource="/workspace/a.txt")
    )
    _allow_read(runtime)
    base = runtime.evaluate_capability(
        CapabilityRequest(
            request_id="req-decline-time-2",
            capability="fs.read",
            resource="/workspace/a.txt",
            arguments={"path": "/workspace/a.txt"},
        )
    )
    decline = _confirm(runtime, "decline_request", {})
    assert decline.arguments == base.arguments
    assert decline.occurred_at_utc >= base.occurred_at_utc
    runtime.close()
