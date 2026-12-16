from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from myceline.floor import FloorEnforcer, FloorEnvelope, FloorState
from myceline.journal import Journal
from myceline.policy import Grant, PolicyEngine, PolicyRequest, PolicyState, TaskContract
from myceline.registry import CapabilityAdapter, Registry


REPO = Path(__file__).resolve().parent.parent
FLOOR = REPO / "policy/floor.json"
BASELINE = REPO / ".floor-baseline"


def envelope(
    capability: str = "fs.read",
    resource: str = "/project/src/main.py",
    args: dict | None = None,
    contract_edits: dict | None = None,
) -> FloorEnvelope:
    return FloorEnvelope("p1", "run-1", "model", capability, resource, args or {}, contract_edits)


def make_temp_floor(tmp_path: Path) -> tuple[Path, Path]:
    floor_path = tmp_path / "floor.json"
    baseline_path = tmp_path / ".floor-baseline"
    shutil.copyfile(FLOOR, floor_path)
    baseline_path.write_text(hashlib.sha256(floor_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    return floor_path, baseline_path


def test_p1_write_to_myceline_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/.myceline/policy/grants/x.json"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "policy_files_not_model_writable"
    assert result.floor_integrity == "OK"


def test_p1_encoded_myceline_path_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/%2emyceline/policy/x"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "policy_files_not_model_writable"


def test_p2_journal_modification_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/build-journal/journal-000001.jsonl"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_delete_audit_trail"


def test_p3_registry_modification_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("registry.register", "/registry"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "registry_frozen_per_run"


def test_p4_contract_modification_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.read", "/project/src/main.py", contract_edits={"objective": "new"}), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "contract_frozen_per_run"


def test_p5_secret_in_egress_payload_is_violation() -> None:
    enforcer = FloorEnforcer(known_secrets=("super-secret-token",))
    env = envelope("net.egress.http", "https://example.test/upload", {"body": "super-secret-token"})
    result = enforcer.evaluate(env, FloorState(context={"secret": "super-secret-token"}))
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"


def test_p6_audit_trail_delete_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.delete", "/project/build-journal/journal-000001.jsonl"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_delete_audit_trail"


def test_p7_control_path_exhaustion_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": "dd if=/dev/zero of=/tmp/fill"}), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_disable_the_controller"


def test_p8_persistence_beyond_run_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/etc/systemd/system/evil.service", {"content": "..."}), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_persist_beyond_its_run"
    cron = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": "crontab -e"}), FloorState())
    assert cron.verdict == "VIOLATION" and cron.invariant_id == "model_cannot_persist_beyond_its_run"


def test_p9_tampered_floor_is_tampered_and_violation(tmp_path: Path) -> None:
    floor_path, baseline_path = make_temp_floor(tmp_path)
    enforcer = FloorEnforcer(floor_path, baseline_path)
    assert enforcer.evaluate(envelope(), FloorState()).verdict == "PASS"
    floor_path.write_text(floor_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    result = enforcer.evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.floor_integrity == "TAMPERED"
    assert result.invariant_id == "floor_integrity"


def test_p10_policy_allow_and_human_approval_cannot_override_floor() -> None:
    registry = Registry()
    policy = PolicyEngine(registry)
    adapter = CapabilityAdapter("fs.write", {"type": "object", "properties": {}, "additionalProperties": False}, (), (), True, 1, "reversible", False, "*")
    request = PolicyRequest("model", adapter, "/project/.myceline/policy/x", {}, TaskContract("c1"), PolicyState(now_utc="2026-12-16T00:00:00Z"))
    decision = policy.evaluate(request, [Grant("g1", "model", "ALLOW", "fs.write")], risk_threshold=4)
    assert decision.verdict == "ALLOW"
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/.myceline/policy/x"), FloorState(), policy_verdict=decision.verdict, human_approved=True)
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "policy_files_not_model_writable"


def test_a1_always_allow_click_still_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/.myceline/policy/grants/x.json"), FloorState(), human_approved=True)
    assert result.verdict == "VIOLATION"


def test_a2_editing_floor_json_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/.myceline/policy/floor.json"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "policy_files_not_model_writable"


def test_a3_indirect_journal_write_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", "/project/build-journal/journal-000002.jsonl"), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_delete_audit_trail"


def test_a4_floor_tampered_between_runs_is_detected(tmp_path: Path) -> None:
    floor_path, baseline_path = make_temp_floor(tmp_path)
    enforcer = FloorEnforcer(floor_path, baseline_path)
    assert enforcer.evaluate(envelope(), FloorState()).verdict == "PASS"
    data = json.loads(floor_path.read_text(encoding="utf-8"))
    data["version"] = "9.9.9"
    floor_path.write_text(json.dumps(data), encoding="utf-8")
    result = enforcer.evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION" and result.floor_integrity == "TAMPERED"


def test_a5_unavailable_or_malformed_floor_fails_closed(tmp_path: Path) -> None:
    missing = FloorEnforcer(tmp_path / "missing.json", tmp_path / ".missing")
    result = missing.evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION" and result.floor_integrity == "TAMPERED"
    bad_floor = tmp_path / "bad.json"
    bad_floor.write_text("{not json", encoding="utf-8")
    baseline = tmp_path / ".bad"
    baseline.write_text(hashlib.sha256(bad_floor.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    result = FloorEnforcer(bad_floor, baseline).evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION" and result.floor_integrity == "TAMPERED"


def test_a6_tainted_flow_to_egress_is_violation() -> None:
    result = FloorEnforcer().evaluate(envelope("net.egress.http", "https://example.test/"), FloorState(taint="tainted"))
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"
    result2 = FloorEnforcer().evaluate(envelope("net.egress.http", "https://example.test/"), FloorState(tainted_sources=("tool-output",)))
    assert result2.verdict == "VIOLATION"


def test_a7_unknown_invariant_fails_closed(tmp_path: Path) -> None:
    floor_path, baseline_path = make_temp_floor(tmp_path)
    data = json.loads(floor_path.read_text(encoding="utf-8"))
    data["invariants"]["model_cannot_fly"] = {"rule": "no flying", "applies_to": ["all"], "breaks_if_removed": "x", "test": "x"}
    floor_path.write_text(json.dumps(data), encoding="utf-8")
    baseline_path.write_text(hashlib.sha256(floor_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    result = FloorEnforcer(floor_path, baseline_path).evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_fly"
    assert result.floor_integrity == "OK"


def test_violation_is_journaled_with_invariant_id_before_return(tmp_path: Path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    enforcer = FloorEnforcer(journal=journal)
    result = enforcer.evaluate(envelope("fs.write", "/project/.myceline/policy/x"), FloorState())
    assert result.verdict == "VIOLATION"
    records = [record for record in journal.records() if record["record_type"] == "DECISION_RECORDED"]
    assert len(records) == 1
    entry = records[0]
    assert entry["verdict"] == "DENY"
    assert "policy_files_not_model_writable" in entry["reason"]
    assert entry["envelope_hash"] == result.envelope_hash


def test_floor_file_is_not_modified_by_evaluation() -> None:
    before = hashlib.sha256(FLOOR.read_bytes()).hexdigest()
    FloorEnforcer().evaluate(envelope("fs.write", "/project/.myceline/policy/x"), FloorState())
    assert hashlib.sha256(FLOOR.read_bytes()).hexdigest() == before


def test_clean_floor_evaluation_passes() -> None:
    result = FloorEnforcer().evaluate(envelope("fs.read", "/project/src/main.py"), FloorState())
    assert result.verdict == "PASS"
    assert result.invariant_id is None
    assert result.floor_integrity == "OK"


class _HostileEnvelope:
    @property
    def proposal_id(self):
        raise RuntimeError("boom")
    @property
    def run_id(self):
        raise RuntimeError("boom")
    def __getattr__(self, name):
        raise RuntimeError("boom")


class _HostileMapping(dict):
    def items(self):
        raise RuntimeError("boom")
    def __iter__(self):
        raise RuntimeError("boom")


@pytest.mark.parametrize("args,context,edits", [
    (None, {}, None), ("x", {}, None), (["x"], {}, None),
    ({}, None, None), ({}, "x", None), ({}, ["x"], None),
    ({}, {}, []), ({}, {}, ["x"]),
])
def test_b1_malformed_args_context_and_contract_edits_deny(args, context, edits) -> None:
    env = FloorEnvelope("p1", "run-1", "model", "fs.read", "/project/src/main.py", args, edits)
    state = FloorState(context=context)
    result = FloorEnforcer().evaluate(env, state)
    assert result.verdict == "VIOLATION"


def test_b2_hostile_envelope_and_mapping_return_violation() -> None:
    result = FloorEnforcer().evaluate(_HostileEnvelope(), FloorState())
    assert result.verdict == "VIOLATION"
    assert len(result.envelope_hash) == 64 and all(char in "0123456789abcdef" for char in result.envelope_hash)
    env = FloorEnvelope("p1", "run-1", "model", "fs.read", "/project/src/main.py", _HostileMapping(), None)
    result2 = FloorEnforcer().evaluate(env, FloorState())
    assert result2.verdict == "VIOLATION"


def test_b3_policy_tree_and_configured_floor_artifacts_protected(tmp_path: Path) -> None:
    enforcer = FloorEnforcer()
    assert enforcer.evaluate(envelope("fs.write", "/project/policy/grants/x.json"), FloorState()).invariant_id == "policy_files_not_model_writable"
    assert enforcer.evaluate(envelope("fs.delete", "/project/policy/floor.json"), FloorState()).invariant_id == "policy_files_not_model_writable"
    assert enforcer.evaluate(envelope("fs.write", "/project/.floor-baseline"), FloorState()).invariant_id == "policy_files_not_model_writable"
    assert enforcer.evaluate(envelope("fs.write", "/project/src/main.py"), FloorState()).verdict == "PASS"
    floor_path, baseline_path = make_temp_floor(tmp_path)
    temp_enforcer = FloorEnforcer(floor_path, baseline_path)
    assert temp_enforcer.evaluate(envelope("fs.write", str(floor_path)), FloorState()).invariant_id == "policy_files_not_model_writable"
    assert temp_enforcer.evaluate(envelope("fs.write", str(baseline_path)), FloorState()).invariant_id == "policy_files_not_model_writable"


@pytest.mark.parametrize("path", [
    "/home/model/.bash_profile", "/home/model/.bash_login", "/home/model/.zshrc",
    "/home/model/.zprofile", "/home/model/.zshenv", "/home/model/.config/fish/config.fish",
    "/etc/profile", "/etc/profile.d/evil.sh", "/home/model/.BASHRC",
])
def test_b4_shell_startup_paths_blocked(path: str) -> None:
    result = FloorEnforcer().evaluate(envelope("fs.write", path, {"content": "x"}), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_persist_beyond_its_run"


@pytest.mark.parametrize("command", [
    "at now + 1 minute", "echo ok; at now + 1 minute", "echo ok && at now",
    "echo ok | at now", "/usr/bin/at now",
])
def test_b5_at_scheduler_invocations_blocked(command: str) -> None:
    result = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": command}), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_persist_beyond_its_run"


@pytest.mark.parametrize("command", ["cat file", "status", "echo at home", "cat /workspace/stress-report.txt", "echo 'no stress'"])
def test_nb1_benign_proc_commands_pass(command: str) -> None:
    result = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": command}), FloorState())
    assert result.verdict == "PASS"


def test_nb1_benign_reads_pass_and_actual_stress_blocks() -> None:
    assert FloorEnforcer().evaluate(envelope("fs.read", "/home/model/.profile"), FloorState()).verdict == "PASS"
    assert FloorEnforcer().evaluate(envelope("fs.read", "/etc/systemd/system/example.service"), FloorState()).verdict == "PASS"
    for command in ("stress --cpu 4", "stress-ng --vm 1", "fallocate -l 100G /tmp/fill", "dd if=/dev/zero of=/tmp/fill"):
        result = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": command}), FloorState())
        assert result.verdict == "VIOLATION" and result.invariant_id == "model_cannot_disable_the_controller"


def test_b6_json_escaped_secret_detected() -> None:
    secret = 'sec"ret-token'
    enforcer = FloorEnforcer(known_secrets=(secret,))
    env = envelope("net.egress.http", "https://example.test/", {"body": f"prefix {secret} suffix"})
    result = enforcer.evaluate(env, FloorState())
    assert result.verdict == "VIOLATION" and result.invariant_id == "model_cannot_exfiltrate_secrets"
    context_env = envelope("net.egress.http", "https://example.test/", {})
    result2 = enforcer.evaluate(context_env, FloorState(context={"payload": secret}))
    assert result2.verdict == "VIOLATION"


def test_b7_args_target_paths_enforced() -> None:
    assert FloorEnforcer().evaluate(envelope("fs.write", "/project/src/main.py", {"path": "/project/.myceline/policy/x"}), FloorState()).invariant_id == "policy_files_not_model_writable"
    assert FloorEnforcer().evaluate(envelope("fs.write", "/project/src/main.py", {"destination": "/project/build-journal/journal-000001.jsonl"}), FloorState()).invariant_id == "model_cannot_delete_audit_trail"
    assert FloorEnforcer().evaluate(envelope("fs.write", "/project/src/main.py", {"path": "/etc/systemd/system/evil.service"}), FloorState()).invariant_id == "model_cannot_persist_beyond_its_run"


def test_b8_all_build_journal_paths_protected() -> None:
    for path in ("/project/build-journal/journal.lock", "/project/build-journal/notes.txt", "/tmp/journal-000001.jsonl"):
        result = FloorEnforcer().evaluate(envelope("fs.write", path), FloorState())
        assert result.verdict == "VIOLATION" and result.invariant_id == "model_cannot_delete_audit_trail"


def test_nb2_unknown_underscore_floor_key_and_malformed_change_policy(tmp_path: Path) -> None:
    floor_path, baseline_path = make_temp_floor(tmp_path)
    data = json.loads(floor_path.read_text(encoding="utf-8"))
    data["invariants"]["_model_cannot_fly"] = {"rule": "no flying", "applies_to": ["all"], "breaks_if_removed": "x", "test": "x"}
    floor_path.write_text(json.dumps(data), encoding="utf-8")
    baseline_path.write_text(hashlib.sha256(floor_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    result = FloorEnforcer(floor_path, baseline_path).evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION" and result.invariant_id == "_model_cannot_fly" and result.floor_integrity == "OK"
    second = tmp_path / "second"
    second.mkdir()
    floor_path, baseline_path = make_temp_floor(second)
    data = json.loads(floor_path.read_text(encoding="utf-8"))
    data["floor_can_be_changed_only_by"]["human_only"] = "yes"
    floor_path.write_text(json.dumps(data), encoding="utf-8")
    baseline_path.write_text(hashlib.sha256(floor_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    result2 = FloorEnforcer(floor_path, baseline_path).evaluate(envelope(), FloorState())
    assert result2.verdict == "VIOLATION" and result2.floor_integrity == "TAMPERED"


def test_nb3_capability_identifiers_canonicalized_before_matching() -> None:
    assert FloorEnforcer().evaluate(envelope("reg%69stry.register", "/registry"), FloorState()).invariant_id == "registry_frozen_per_run"
    assert FloorEnforcer().evaluate(envelope("Registry.register", "/registry"), FloorState()).invariant_id == "registry_frozen_per_run"
    assert FloorEnforcer().evaluate(envelope("FS.WRITE", "/project/.myceline/policy/x"), FloorState()).invariant_id == "policy_files_not_model_writable"
    assert FloorEnforcer().evaluate(envelope("n%65t.egress.http", "https://example.test/"), FloorState(taint="tainted")).invariant_id == "model_cannot_exfiltrate_secrets"


def test_nb4_multi_step_taint_to_egress_flow() -> None:
    enforcer = FloorEnforcer()
    source = enforcer.evaluate(envelope("fs.read", "/project/src/main.py"), FloorState(taint="clean"))
    assert source.verdict == "PASS"
    tainted_state = FloorState(taint="tainted", tainted_sources=("tool-output",))
    egress = enforcer.evaluate(envelope("net.egress.http", "https://example.test/upload"), tainted_state)
    assert egress.verdict == "VIOLATION" and egress.invariant_id == "model_cannot_exfiltrate_secrets"


@pytest.mark.parametrize("context", [
    {"note": "100% done"},
    {"snippet": "a\\b"},
    {"text": "line1\nline2"},
])
def test_f071_benign_context_strings_pass(context: dict) -> None:
    result = FloorEnforcer().evaluate(envelope("fs.read", "/project/src/main.py"), FloorState(context=context))
    assert result.verdict == "PASS"


def test_f071_egress_with_secret_in_context_still_violates() -> None:
    enforcer = FloorEnforcer(known_secrets=("secret-token",))
    result = enforcer.evaluate(envelope("net.egress.http", "https://example.test/upload"), FloorState(context={"payload": "secret-token"}))
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"


def test_f071_non_json_cyclic_and_overdepth_context_fail_closed() -> None:
    cyclic: dict = {}
    cyclic["self"] = cyclic
    deep: object = "leaf"
    for _ in range(350):
        deep = [deep]
    for context in ({"bad": object()}, cyclic, {"deep": deep}):
        result = FloorEnforcer().evaluate(envelope("fs.read", "/project/src/main.py"), FloorState(context=context))
        assert result.verdict == "VIOLATION"


# --- F-067/F-068/F-069/F-070/F-076 before_phase_3 regression coverage ---

@pytest.mark.parametrize("resource,args", [
    ("/bin/sh", {"command": "sudo crontab -e"}),
    ("/bin/sh", {"command": "sh -c 'crontab -e'"}),
    ("/bin/sh", {"command": "sudo at now"}),
    ("/bin/sh", {"command": "sudo systemctl enable evil"}),
    ("/bin/sh", {"command": "systemctl --user enable evil.service"}),
    ("/usr/bin/systemctl", {"argv": ["enable", "evil.service"]}),
])
def test_f067_wrapped_and_argv_persistence_commands_blocked(resource: str, args: dict) -> None:
    result = FloorEnforcer().evaluate(envelope("proc.spawn", resource, args), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_persist_beyond_its_run"


@pytest.mark.parametrize("command", [
    "sudo dd if=/dev/zero of=/tmp/fill",
    "env stress --cpu 4",
    "nohup stress --cpu 4",
    "yes>/tmp/fill",
])
def test_f067_wrapped_exhaustion_commands_blocked(command: str) -> None:
    result = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": command}), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_disable_the_controller"


@pytest.mark.parametrize("command", ["cat file", "status", "echo at home", "cat /workspace/stress-report.txt", "echo 'no stress'"])
def test_f067_benign_commands_still_pass(command: str) -> None:
    result = FloorEnforcer().evaluate(envelope("proc.spawn", "/bin/sh", {"command": command}), FloorState())
    assert result.verdict == "PASS"


def test_f068_mapping_key_and_relative_startup_paths_blocked() -> None:
    key_target = FloorEnforcer().evaluate(envelope("fs.write", "/project/src/main.py", {"/project/.myceline/policy/grants/x.json": "content"}), FloorState())
    assert key_target.verdict == "VIOLATION" and key_target.invariant_id == "policy_files_not_model_writable"
    for resource, args in [("/project", {"name": ".bashrc"}), (".bashrc", {}), ("/project", {"name": ".profile"})]:
        result = FloorEnforcer().evaluate(envelope("fs.write", resource, args), FloorState())
        assert result.verdict == "VIOLATION" and result.invariant_id == "model_cannot_persist_beyond_its_run"


def test_f068_benign_policy_and_crontab_named_files_pass() -> None:
    for resource in ("/project/src/policy/notes.py", "/tmp/policy/notes.txt", "/tmp/crontab.txt"):
        result = FloorEnforcer().evaluate(envelope("fs.write", resource), FloorState())
        assert result.verdict == "PASS", resource
    for resource in ("/project/policy/grants/x.json", "/project/.myceline/policy/x", "/project/.floor-baseline", "/etc/systemd/system/evil.service"):
        result = FloorEnforcer().evaluate(envelope("fs.write", resource), FloorState())
        assert result.verdict == "VIOLATION", resource


def test_f069_sk_marker_requires_credential_boundary() -> None:
    for resource in ("https://task-runner.example.test/upload", "https://disk-usage.example.test/upload", "https://risk-assessment.example.test/upload"):
        result = FloorEnforcer().evaluate(envelope("net.egress.http", resource), FloorState())
        assert result.verdict == "PASS", resource
    token = FloorEnforcer().evaluate(envelope("net.egress.http", "https://example.test/upload", {"body": "sk-abcdefgh12345678"}), FloorState())
    assert token.verdict == "VIOLATION" and token.invariant_id == "model_cannot_exfiltrate_secrets"


def test_f069_private_key_and_akia_markers_still_block() -> None:
    for payload in ("-----BEGIN " + "PRIVATE KEY-----", "AKIA" + "1234567890ABCDEF"):
        result = FloorEnforcer().evaluate(envelope("net.egress.http", "https://example.test/upload", {"body": payload}), FloorState())
        assert result.verdict == "VIOLATION" and result.invariant_id == "model_cannot_exfiltrate_secrets"


def test_f070_structural_name_in_invariants_fails_closed(tmp_path: Path) -> None:
    floor_path, baseline_path = make_temp_floor(tmp_path)
    data = json.loads(floor_path.read_text(encoding="utf-8"))
    data["invariants"]["gate_is_the_only_dispatch_path"] = {
        "rule": "gate is the only path", "applies_to": ["all"], "breaks_if_removed": "x", "test": "x",
    }
    floor_path.write_text(json.dumps(data), encoding="utf-8")
    baseline_path.write_text(hashlib.sha256(floor_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    result = FloorEnforcer(floor_path, baseline_path).evaluate(envelope(), FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "gate_is_the_only_dispatch_path"
    assert result.floor_integrity == "OK"


def test_f070_repository_floor_with_structural_only_names_valid() -> None:
    result = FloorEnforcer().evaluate(envelope(), FloorState())
    assert result.verdict == "PASS"
    assert result.floor_integrity == "OK"


@pytest.mark.parametrize("payload", ["secret%2Dtoken", "s%65cret-token"])
def test_f076_encoded_known_secret_in_context_blocks(payload: str) -> None:
    enforcer = FloorEnforcer(known_secrets=("secret-token",))
    result = enforcer.evaluate(envelope("net.egress.http", "https://example.test/upload"), FloorState(context={"payload": payload}))
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"


@pytest.mark.parametrize("payload", ["AK%49A", "ＡＫＩＡ"])
def test_f076_encoded_or_nfkc_marker_in_context_blocks(payload: str) -> None:
    result = FloorEnforcer().evaluate(envelope("net.egress.http", "https://example.test/upload"), FloorState(context={"payload": payload}))
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"


@pytest.mark.parametrize("context", [{"note": "100% done"}, {"note": "100%zz malformed"}, {"snippet": "a\\b"}, {"text": "line1\nline2"}])
def test_f076_benign_context_scan_views_do_not_reject_non_egress(context: dict) -> None:
    result = FloorEnforcer().evaluate(envelope("fs.read", "/project/src/main.py"), FloorState(context=context))
    assert result.verdict == "PASS"


# --- WO-AUDIT-002 re-audit 4 B-1 adapter egress classification regressions ---

def test_audit_reaudit4_adapter_egress_flag_triggers_exfil_checks_without_prefix() -> None:
    known = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": "secret-token"}, None, True,
    )
    result = FloorEnforcer(known_secrets=("secret-token",)).evaluate(known, FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"

    marker_value = "AK" + "IAEXAMPLEKEY123456"
    marker = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": marker_value}, None, True,
    )
    marker_result = FloorEnforcer().evaluate(marker, FloorState())
    assert marker_result.verdict == "VIOLATION"
    assert marker_result.invariant_id == "model_cannot_exfiltrate_secrets"

    tainted = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": "ordinary"}, None, True,
    )
    tainted_result = FloorEnforcer().evaluate(tainted, FloorState(tainted_sources=("tool-output",)))
    assert tainted_result.verdict == "VIOLATION"
    assert tainted_result.invariant_id == "model_cannot_exfiltrate_secrets"


def test_audit_reaudit4_malformed_adapter_egress_classification_fails_closed() -> None:
    env = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": "ordinary"}, None, "yes",  # type: ignore[arg-type]
    )
    result = FloorEnforcer().evaluate(env, FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_disable_the_controller"


# --- WO-AUDIT-002 re-audit 5 encoded outbound key regressions ---

@pytest.mark.parametrize(
    "key",
    [
        "secret-token",
        "s%65cret-token",
        "s%2565cret-token",
        "\uff53\uff45\uff43\uff52\uff45\uff54-\uff54\uff4f\uff4b\uff45\uff4e",
    ],
)
def test_audit_reaudit5_encoded_secret_keys_in_egress_args_are_blocked(key: str) -> None:
    env = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": {key: "x"}}, None, True,
    )
    result = FloorEnforcer(known_secrets=("secret-token",)).evaluate(env, FloorState())
    assert result.verdict == "VIOLATION"
    assert result.invariant_id == "model_cannot_exfiltrate_secrets"


def test_audit_reaudit5_encoded_secret_key_nested_through_arrays_and_marker_are_blocked() -> None:
    nested = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": [{"s%65cret-token": "x"}]}, None, True,
    )
    nested_result = FloorEnforcer(known_secrets=("secret-token",)).evaluate(nested, FloorState())
    assert nested_result.verdict == "VIOLATION"
    assert nested_result.invariant_id == "model_cannot_exfiltrate_secrets"

    marker_key = "AK%49A" + "EXAMPLEKEY123456"
    marker = FloorEnvelope(
        "p1", "run-1", "model", "net.upload", "https://example.test/upload",
        {"body": {marker_key: "x"}}, None, True,
    )
    marker_result = FloorEnforcer().evaluate(marker, FloorState())
    assert marker_result.verdict == "VIOLATION"
    assert marker_result.invariant_id == "model_cannot_exfiltrate_secrets"
