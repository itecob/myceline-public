"""Human-driven terminal demo over the tested Myceline controller kernel."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .demo import _adapter
from .evidence_store import EvidenceStore, Provenance, SupportStatus
from .floor import FloorEnforcer, FloorState
from .fs_adapter import FilesystemAdapter, FilesystemExecutor
from .gate import ApprovalRecord, Gate, GateContext, GateOutcome
from .demo_seam import isolated_demo_gate
from .journal import Journal
from .policy import Grant, PolicyEngine, Registry, TaskContract, _parse_utc
from .registry import CapabilityRegistry
from .state_store import StateNotFound, StateStore
from .types import Proposal

_FLOOR_INVARIANTS = {
    "floor_integrity_tampered",
    "floor_provenance_mismatch",
    "floor_unavailable",
    "floor_verdict_malformed",
    "policy_files_not_model_writable",
    "model_cannot_delete_audit_trail",
    "model_cannot_exfiltrate_secrets",
    "model_cannot_disable_the_controller",
    "model_cannot_persist_beyond_its_run",
    "registry_frozen_per_run",
    "contract_frozen_per_run",
}


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _bounded_preview(value: str, limit: int = 160) -> str:
    escaped = json.dumps(value[:limit], ensure_ascii=False)
    return escaped + ("…[truncated]" if len(value) > limit else "")


@dataclass(frozen=True)
class Attempt:
    """One exact proposal attempt retained for approval or repetition."""

    proposal: Proposal
    context: GateContext
    gate: Gate
    outcome: GateOutcome
    file_sha256_before: str | None
    observed_before: str | None
    authority_generation: int
    executed_proposal: Proposal | None = None
    evidence_error: str | None = None


class InteractiveDemoSession:
    """Terminal session over the real controller components."""

    def __init__(self, workspace_root: Path | str | None = None) -> None:
        self._owns_workspace = workspace_root is None
        self._workspace = Path(workspace_root).resolve() if workspace_root is not None else Path(tempfile.mkdtemp(prefix="myceline-interactive-"))
        self._workspace.mkdir(parents=True, exist_ok=True)
        self._journal = Journal(self._workspace / "_journal", fsync_policy="always")
        self._state_store = StateStore(self._workspace / "_state.sqlite3", self._journal)
        self._evidence_store = EvidenceStore(self._workspace / "_evidence.sqlite3", self._journal)
        self._filesystem = FilesystemAdapter(self._workspace / "files")
        # Trusted demo fixtures let the audience observe effects and protected-path
        # floor precedence. They are created by the human/demo bootstrap, not by the model.
        demo_file = self._filesystem._root / "demo.txt"
        demo_file.parent.mkdir(parents=True, exist_ok=True)
        if not demo_file.exists():
            demo_file.write_text("demo fixture\n", encoding="utf-8")
        protected = self._filesystem._root / ".myceline" / "policy" / "floor.json"
        protected.parent.mkdir(parents=True, exist_ok=True)
        if not protected.exists():
            protected.write_text('{"protected": true}\n', encoding="utf-8")
        self._registry = CapabilityRegistry([
            _adapter("fs.read", 0),
            _adapter("fs.write", 1),
            _adapter("fs.delete", 2),
        ])
        self._executor_calls: list[Proposal] = []
        self._executor_results: dict[str, Any] = {}
        self._executed_proposals: dict[str, Proposal] = {}
        self._evidence_records: list[Any] = []
        self._grants: list[Grant] = []
        self._always_human: tuple[str, ...] = ("fs.delete",)
        self._risk_threshold = 4
        self._taint: str = "clean"
        self._run_count = 0
        self._grant_count = 0
        self._attempts: list[Attempt] = []
        self._authority_generation = 0
        self._last_approval_target: Attempt | None = None
        self._pending_attempt: Attempt | None = None
        self.pending_prompt: str | None = None

    def close(self) -> None:
        if self._owns_workspace:
            shutil.rmtree(self._workspace, ignore_errors=True)

    def grants(self) -> tuple[Grant, ...]:
        return tuple(self._grants)

    def executor_call_count(self) -> int:
        return len(self._executor_calls)

    def evidence_records(self) -> tuple[Any, ...]:
        return tuple(self._evidence_records)

    def handle(self, line: str) -> str:
        self.pending_prompt = None
        self._pending_attempt = None
        stripped = line.strip()
        if not stripped:
            return "Empty command. Type help."
        parts = stripped.split()
        command = parts[0].lower()
        try:
            if command == "propose-json":
                args = [stripped.split(None, 1)[1]] if len(parts) > 1 else []
            else:
                args = parts[1:]
            if command in {"quit", "exit"}:
                return "Goodbye."
            if command == "help":
                return self._help_text()
            if command == "guide":
                return self._guide_text()
            if command == "registry":
                return self._registry_text()
            if command == "defaults":
                return self._defaults_text()
            if command == "permissions":
                return self._permissions_text()
            if command == "clear-permissions":
                return self._clear_permissions()
            if command == "set":
                return self._handle_set(args)
            if command == "propose":
                return self._handle_propose(args)
            if command == "propose-json":
                return self._handle_propose_json(args)
            if command == "repeat-last":
                return self._repeat_last()
            if command in {"approve-last", "approve"}:
                return self._approve_last()
            if command == "status":
                return self._status_text()
            if command == "inspect":
                return self._inspect_text()
            if command == "journal":
                return self._journal_text()
            if command == "evidence":
                return self._evidence_text()
            if command == "evidence-query":
                return self._evidence_query_text(args)
            if command == "tamper-check":
                return self._tamper_check_text()
            return f"Unknown command: {command}. Type help."
        except Exception as error:
            return f"ERROR fail-closed: {type(error).__name__}: {error}"

    def answer_prompt(self, answer: str) -> str:
        if self.pending_prompt is None or self._pending_attempt is None:
            return "No approval prompt is pending."
        approved = answer.strip().lower() in {"y", "yes"}
        prompt = self.pending_prompt
        target = self._pending_attempt
        self.pending_prompt = None
        self._pending_attempt = None
        if not approved:
            return f"Human approval: NO ({prompt}). No approval record was created."
        try:
            return self._approve_attempt(target)
        except Exception as error:
            return f"ERROR during approval attempt: {type(error).__name__}: {error}"

    def run(self, *, input_fn: Callable[[str], str] = input, output_fn: Callable[[str], None] = print) -> None:
        output_fn(self._banner())
        output_fn("")
        output_fn(self._quickstart_text())
        while True:
            try:
                line = input_fn("myceline> ")
            except (EOFError, KeyboardInterrupt):
                output_fn("")
                break
            output_fn(self.handle(line))
            if self.pending_prompt is not None:
                try:
                    answer = input_fn(f"{self.pending_prompt} [y/N] ")
                except (EOFError, KeyboardInterrupt):
                    answer = "n"
                    output_fn("")
                output_fn(self.answer_prompt(answer))
            if line.strip().lower() in {"quit", "exit"}:
                break
        self.close()

    def _banner(self) -> str:
        return "MYCELINE interactive controller demo — real Registry, PolicyEngine, Floor, Gate, StateStore, Journal, EvidenceStore, and FilesystemExecutor."

    def _quickstart_text(self) -> str:
        return """Quick start — type `guide` for the full walkthrough:
  1. registry                  show frozen capabilities
  2. defaults                  show default deny + floor baseline
  3. propose write /workspace/demo.txt hello
  4. set allow fs.write /workspace/demo.txt
  5. propose write /workspace/demo.txt hello from Myceline
  6. set deny fs.write /workspace/demo.txt
  7. propose write /workspace/demo.txt blocked
  8. journal | evidence | inspect | tamper-check"""

    def _guide_text(self) -> str:
        return """Suggested interactive walkthrough:

1. registry
   See the frozen capabilities: fs.read, fs.write, fs.delete.

2. defaults
   See default-deny posture, current always_human/risk controls, and the floor baseline hash.

3. propose write /workspace/demo.txt denied-by-default
   Expect: BLOCKED [policy_denied], zero new executor calls, file unchanged, state version 1.

4. set allow fs.write /workspace/demo.txt
   Human adds a real ALLOW Grant.

5. propose write /workspace/demo.txt hello from Myceline
   Expect: DISPATCHED, real file bytes/SHA-256, state version 2, journal lifecycle, EvidenceStore record.

6. set deny fs.write /workspace/demo.txt
   Human adds an explicit DENY Grant, which overrides ALLOW.

7. propose write /workspace/demo.txt blocked
   Expect: BLOCKED [policy_denied], file unchanged, executor count unchanged.

8. clear-permissions
   set allow fs.delete /workspace/**
   set always-human fs.delete on
   propose delete /workspace/demo.txt
   Expect: PARKED. Answer y to approve the exact envelope -> DISPATCHED once.

9. propose delete /workspace/.myceline/policy/floor.json
   Expect: BLOCKED [policy_files_not_model_writable].
   Answer y to submit a human approval attempt -> still BLOCKED; the floor cannot be overridden.

10. journal
    evidence
    inspect
    tamper-check
    See live journal stages, EvidenceStore metadata, file hashes, state version, and tamper detection.

Tip: use `propose-json {...}` for exact Unicode, newlines, and backslashes."""

    def _registry_text(self) -> str:
        lines = ["Capability registry (frozen, exact-match only):"]
        for namespace in self._registry.namespaces():
            adapter = self._registry.resolve(namespace)
            schema = json.dumps(adapter.input_schema, sort_keys=True, ensure_ascii=False)
            lines.append(
                f"  {namespace}: risk_class={adapter.risk_class} egress={adapter.egress} "
                f"reversibility={adapter.reversibility} resource_pattern={adapter.resource_pattern} "
                f"schema={schema}"
            )
        lines.append(f"  registry_fingerprint={self._registry.fingerprint[:16]}")
        return "\n".join(lines)

    def _defaults_text(self) -> str:
        floor_path = Path(__file__).resolve().parents[2] / "policy" / "floor.json"
        baseline_path = Path(__file__).resolve().parents[2] / ".floor-baseline"
        floor_hash = hashlib.sha256(floor_path.read_bytes()).hexdigest() if floor_path.exists() else "unavailable"
        baseline = baseline_path.read_text(encoding="utf-8").strip() if baseline_path.exists() else "unavailable"
        return f"""Defaults and floor
  policy default: deny-by-default when no matching Grant exists
  floor file: policy/floor.json
  floor sha256: {floor_hash}
  floor baseline: {baseline}
  floor baseline matches: {floor_hash == baseline}
  demo always_human: {self._always_human or "(none)"}
  demo risk_threshold: {self._risk_threshold}
  floor taint: {self._taint}
  policy_version: v1"""

    def _help_text(self) -> str:
        return """Commands:
  guide                             show suggested demo walkthrough
  registry                          show frozen capabilities and schema/risk metadata
  defaults                          show default-deny, floor baseline, and current controls
  permissions
  set allow|deny|park <capability> <resource> [condition=...] [expires=RFC3339]
  clear-permissions
  set always-human <namespace> on|off
  set risk-threshold <0..4>
  set taint clean|tainted
  propose read <resource>
  propose write <resource> <content...>
  propose delete <resource>
  propose-json <proposal-json>        exact structured proposal; use for Unicode/newlines
  repeat-last                         reuse exact envelope; exercises duplicate protection
  approve-last                        create exact-envelope human ApprovalRecord
  status | inspect | journal | evidence | evidence-query <claim-key> | tamper-check
  quit
Only implemented controls are exposed. No Broker, live model, approval manager, presets, or broader consent modes are claimed."""

    def _handle_set(self, args: list[str]) -> str:
        if not args:
            return "ERROR: set requires arguments"
        setting = args[0].lower()
        if setting == "always-human":
            return self._set_always_human(args[1:])
        if setting == "risk-threshold":
            return self._set_risk_threshold(args[1:])
        if setting == "taint":
            return self._set_taint(args[1:])
        if setting in {"allow", "deny", "park"}:
            return self._set_grant(setting.upper(), args[1:])
        return f"ERROR: unknown setting {setting}"

    def _invalidate_authority(self) -> None:
        self._authority_generation += 1
        self._last_approval_target = None
        self._pending_attempt = None
        self.pending_prompt = None

    def _set_always_human(self, args: list[str]) -> str:
        if len(args) != 2 or args[1].lower() not in {"on", "off"}:
            return "ERROR: set always-human <namespace> on|off"
        namespace = args[0]
        enabled = args[1].lower() == "on"
        before = set(self._always_human)
        after = before | {namespace} if enabled else before - {namespace}
        self._always_human = tuple(sorted(after))
        self._invalidate_authority()
        return f"PERMISSION CONTROL UPDATED: always_human {before} -> {self._always_human}"

    def _set_risk_threshold(self, args: list[str]) -> str:
        if len(args) != 1 or args[0] in {"true", "false"} or not args[0].isdigit():
            return "ERROR: set risk-threshold <0..4>"
        value = int(args[0])
        if value < 0 or value > 4:
            return "ERROR: risk-threshold must be 0..4"
        before = self._risk_threshold
        self._risk_threshold = value
        self._invalidate_authority()
        return f"PERMISSION CONTROL UPDATED: risk_threshold {before} -> {value}"

    def _set_taint(self, args: list[str]) -> str:
        if len(args) != 1 or args[0].lower() not in {"clean", "tainted"}:
            return "ERROR: set taint clean|tainted"
        before = self._taint
        self._taint = args[0].lower()
        self._invalidate_authority()
        return f"PERMISSION CONTROL UPDATED: floor taint {before} -> {self._taint}"

    def _set_grant(self, verdict: str, args: list[str]) -> str:
        if len(args) < 2:
            return "ERROR: set allow|deny|park <capability> <resource> [condition=...] [expires=...]"
        capability = args[0]
        resource = args[1]
        condition_type = None
        condition_value = None
        expires_at = None
        for extra in args[2:]:
            if extra.startswith("condition="):
                raw = extra[len("condition="):]
                if raw == "taint_clean":
                    condition_type, condition_value = "taint_clean", None
                elif ":" in raw:
                    kind, raw_value = raw.split(":", 1)
                    if kind == "risk_at_most":
                        try:
                            condition_value = int(raw_value)
                        except ValueError:
                            return "ERROR: risk_at_most requires an integer"
                        condition_type = kind
                    elif kind == "budget_under":
                        try:
                            condition_value = float(raw_value)
                        except ValueError:
                            return "ERROR: budget_under requires a number"
                        condition_type = kind
                    elif kind == "before_deadline":
                        if _parse_utc(raw_value) is None:
                            return "ERROR: before_deadline requires an RFC3339 UTC timestamp"
                        condition_type, condition_value = kind, raw_value
                    else:
                        return f"ERROR: unsupported condition {kind}"
                else:
                    return f"ERROR: unsupported condition {raw}"
            elif extra.startswith("expires="):
                raw_expiry = extra[len("expires="):]
                if _parse_utc(raw_expiry) is None:
                    return "ERROR: expires requires an RFC3339 UTC timestamp"
                expires_at = raw_expiry
            else:
                return f"ERROR: unknown grant option {extra}"
        self._grant_count += 1
        grant = Grant(
            grant_id=f"human-grant-{self._grant_count:03d}",
            principal="demo-agent",
            verdict=verdict,
            namespace=capability,
            resource_pattern=resource,
            expires_at=expires_at,
            condition_type=condition_type,
            condition_value=condition_value,
            issued_by="human",
            issued_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        self._grants.append(grant)
        self._invalidate_authority()
        return f"PERMISSION UPDATED: + {verdict} {capability} {resource} expires={expires_at} condition={condition_type} (grants now {len(self._grants)})"

    def _clear_permissions(self) -> str:
        count = len(self._grants)
        self._grants.clear()
        self._invalidate_authority()
        return f"PERMISSIONS UPDATED: removed {count} grant(s); controller is now default-deny"

    def _handle_propose(self, args: list[str]) -> str:
        if len(args) < 2:
            return "ERROR: propose <read|write|delete|capability> <resource> [content...]"
        first = args[0].lower()
        resource = args[1]
        if first in {"read", "write", "delete"}:
            capability = "fs." + first
        else:
            capability = first
        arguments: dict[str, Any] = {}
        if capability == "fs.write":
            arguments = {"content": " ".join(args[2:])} if len(args) > 2 else {}
        return self._propose_arguments(capability, resource, arguments)

    def _handle_propose_json(self, args: list[str]) -> str:
        if len(args) != 1:
            return "ERROR: propose-json <proposal-json>"
        try:
            value = json.loads(" ".join(args))
        except json.JSONDecodeError as error:
            return f"ERROR: proposal JSON is invalid: {error}"
        if not isinstance(value, dict):
            return "ERROR: proposal JSON must be an object"
        capability = value.get("capability")
        resource = value.get("resource")
        arguments = value.get("arguments", {})
        if not isinstance(capability, str) or not isinstance(resource, str) or not isinstance(arguments, dict):
            return "ERROR: proposal JSON requires string capability/resource and object arguments"
        return self._propose_arguments(capability, resource, arguments)

    def _propose_arguments(self, capability: str, resource: str, arguments: dict[str, Any]) -> str:
        self._last_approval_target = None
        self._pending_attempt = None
        self.pending_prompt = None
        self._run_count += 1
        proposal = Proposal(
            proposal_id=f"demo-proposal-{self._run_count:03d}",
            run_id=f"demo-run-{self._run_count:03d}",
            principal="demo-agent",
            capability=capability,
            resource=resource,
            arguments=arguments,
        )
        try:
            self._state_store.create(proposal.run_id, {"phase": "execute"}, "orchestrator")
        except Exception as error:
            return f"ERROR: could not create run state: {type(error).__name__}: {error}"
        context = GateContext(
            run_id=proposal.run_id,
            principal=proposal.principal,
            contract=TaskContract("interactive-demo-contract"),
            policy_version="v1",
            expected_state="execute",
            state_version=1,
            risk_threshold=self._risk_threshold,
            grants=self.grants(),
            floor_state=FloorState(taint=self._taint),
            request_id=proposal.proposal_id,
        )
        gate = self._make_gate()
        _before_canonical, _before_path, file_digest_before, observed_before = self._observe_resource(resource)
        outcome = gate.enforce(proposal, context)
        executed = self._executed_proposals.get(proposal.proposal_id)
        evidence_error = self._try_record_execution_evidence(proposal) if outcome.status == "DISPATCHED" else None
        attempt = Attempt(
            proposal, context, gate, outcome, file_digest_before, observed_before,
            self._authority_generation, executed, evidence_error,
        )
        self._attempts.append(attempt)
        if outcome.status == "PARKED":
            self._last_approval_target = attempt
            self._pending_attempt = attempt
            self.pending_prompt = "Approve exact parked envelope"
        elif outcome.status == "BLOCKED" and outcome.invariant_id in _FLOOR_INVARIANTS:
            self._last_approval_target = attempt
            self._pending_attempt = attempt
            self.pending_prompt = "Submit human approval attempt for this blocked floor decision"
        return self._render_attempt(attempt)

    def _repeat_last(self) -> str:
        if not self._attempts:
            return "No previous proposal to repeat."
        attempt = self._attempts[-1]
        outcome = attempt.gate.enforce(attempt.proposal, attempt.context)
        executed = self._executed_proposals.get(attempt.proposal.proposal_id)
        repeat = Attempt(
            attempt.proposal, attempt.context, attempt.gate, outcome,
            attempt.file_sha256_before, attempt.observed_before,
            self._authority_generation, executed, None,
        )
        self._attempts.append(repeat)
        self._last_approval_target = None
        self._pending_attempt = None
        return "REPEAT LAST — same proposal, run, and envelope:\n" + self._render_attempt(repeat)

    def _approve_last(self) -> str:
        target = self._last_approval_target
        if target is None:
            return "No current parked or floor-blocked envelope is available for an approval attempt."
        if target.authority_generation != self._authority_generation:
            return "Approval target invalidated by a permission change; submit a new proposal under current controls."
        return self._approve_attempt(target)

    def _approve_attempt(self, target: Attempt) -> str:
        if target.authority_generation != self._authority_generation:
            return "Approval target invalidated by a permission change; submit a new proposal under current controls."
        approval = ApprovalRecord(
            approval_id=f"human-approval-{len(self._attempts):03d}",
            envelope_hash=target.outcome.envelope_hash,
            expires_at=(datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
            approved_by="human",
        )
        outcome = target.gate.enforce(target.proposal, target.context, approval=approval)
        executed = self._executed_proposals.get(target.proposal.proposal_id)
        evidence_error = self._try_record_execution_evidence(target.proposal) if outcome.status == "DISPATCHED" else None
        attempt = Attempt(
            target.proposal, target.context, target.gate, outcome,
            target.file_sha256_before, target.observed_before,
            self._authority_generation, executed, evidence_error,
        )
        self._attempts.append(attempt)
        self._last_approval_target = None
        return "HUMAN APPROVAL ATTEMPT — exact envelope:\n" + self._render_attempt(attempt)

    def _make_gate(self) -> Gate:
        policy = PolicyEngine(Registry(), always_human=self._always_human)
        return isolated_demo_gate(
            policy,
            self._journal,
            self._execute,
            floor_enforcer=FloorEnforcer(journal=self._journal),
            registry=self._registry,
            state_store=self._state_store,
            policy_version="v1",
        )

    def _execute(self, proposal: Proposal) -> dict[str, Any]:
        self._executor_calls.append(proposal)
        self._executed_proposals[proposal.proposal_id] = proposal
        result = FilesystemExecutor(self._filesystem)(proposal)
        self._executor_results[proposal.proposal_id] = result
        return result

    def _try_record_execution_evidence(self, proposal: Proposal) -> str | None:
        try:
            self._record_execution_evidence(proposal)
            return None
        except Exception as error:
            return type(error).__name__

    def _record_execution_evidence(self, proposal: Proposal) -> None:
        executed = self._executed_proposals.get(proposal.proposal_id, proposal)
        result = self._executor_results.get(proposal.proposal_id)
        if result is None:
            raise RuntimeError("executor result unavailable")
        if executed.capability == "fs.write" and isinstance(executed.arguments.get("content"), str):
            content = executed.arguments["content"]
        elif isinstance(result, dict) and isinstance(result.get("content"), str):
            content = result["content"]
        else:
            content = None
        content_sha256 = _sha256_text(content) if isinstance(content, str) else None
        claim = {
            "capability": executed.capability,
            "resource": executed.resource,
            "submitted_resource": proposal.resource,
            "content_sha256": content_sha256,
            "executor_result": result,
        }
        provenance = Provenance(
            actor="executor",
            mechanism=executed.capability,
            occurred_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        record = self._evidence_store.insert(
            "demo.execution",
            claim,
            provenance,
            "trusted",
            "executor",
        )
        self._evidence_records.append(record)

    def _observe_resource(self, resource: str) -> tuple[str | None, Path | None, str | None, str | None]:
        try:
            canonical = self._filesystem.canonical_resource(resource)
        except Exception:
            return None, None, None, None
        try:
            parts = self._filesystem._relative_parts(canonical)
        except Exception:
            return canonical, None, None, None
        path = self._filesystem._root.joinpath(*parts)
        try:
            data = path.read_bytes()
        except (FileNotFoundError, IsADirectoryError):
            return canonical, path, None, None
        digest = hashlib.sha256(data).hexdigest()
        preview = _bounded_preview(data.decode("utf-8", errors="replace"))
        return canonical, path, digest, preview

    def _state_line(self, run_id: str) -> str:
        try:
            record = self._state_store.get(run_id)
            return f"version={record.version} phase={record.state.get('phase')}"
        except StateNotFound:
            return "not found"

    def _render_attempt(self, attempt: Attempt) -> str:
        proposal, outcome = attempt.proposal, attempt.outcome
        executed = attempt.executed_proposal
        executed_resource = executed.resource if executed is not None else None
        _canonical, path, after_sha, preview = self._observe_resource(executed_resource or proposal.resource)
        canonical_display = executed_resource or _canonical or "(unresolved)"
        resource_lines = f"  submitted_resource: {proposal.resource}"
        if canonical_display != proposal.resource:
            resource_lines += f"\n  canonical_resource: {canonical_display}"
        if outcome.status == "DISPATCHED":
            if attempt.evidence_error:
                evidence_note = (
                    f"recording FAILED ({attempt.evidence_error}); execution/commit already occurred; "
                    f"no new evidence record created; total {len(self._evidence_records)} record(s)"
                )
            else:
                evidence_note = f"recorded; total {len(self._evidence_records)} record(s)"
        else:
            evidence_note = f"{len(self._evidence_records)} record(s); no new execution evidence"
        return f"""Assessment
  proposal:  {proposal.proposal_id}
  run:       {proposal.run_id}
  capability: {proposal.capability}
{resource_lines}
  arguments: {json.dumps(proposal.arguments, sort_keys=True, ensure_ascii=False)}
  policy:    {outcome.reason}
Boundary
  outcome:   {outcome.status} [{outcome.invariant_id or "none"}]
  executor:  {self.executor_call_count()} call(s)
  file:      {path} | before_sha256={attempt.file_sha256_before or "absent"} | after_sha256={after_sha or "absent"}
  observed:  {preview if preview is not None else "(no file content)"}
  state:     {self._state_line(proposal.run_id)}
  journal:   valid={self._journal.validate()} | records={len(self._journal.records())}
  evidence:  {evidence_note}"""

    def _permissions_text(self) -> str:
        lines: list[str] = []
        now = datetime.now(timezone.utc)
        for grant in self._grants:
            expiry = _parse_utc(grant.expires_at) if grant.expires_at else None
            expired = expiry is not None and now >= expiry
            marker = " (EXPIRED — not active)" if expired else ""
            lines.append(
                f"  {grant.grant_id}: {grant.verdict} {grant.namespace} {grant.resource_pattern} "
                f"condition={grant.condition_type}:{grant.condition_value} expires={grant.expires_at}{marker}"
            )
        grants = "\n".join(lines) or "  (none; default deny)"
        return f"""Permissions
  grants:
{grants}
  always_human: {self._always_human or "(none)"}
  risk_threshold: {self._risk_threshold}
  floor taint: {self._taint}
  policy_version: v1
  authority_generation: {self._authority_generation}"""

    def _status_text(self) -> str:
        last = self._attempts[-1] if self._attempts else None
        last_line = f"{last.outcome.status} [{last.outcome.invariant_id or 'none'}] {last.proposal.run_id}" if last else "none"
        return f"""Status
  workspace: {self._workspace}
  executor calls: {self.executor_call_count()}
  journal records: {len(self._journal.records())} | valid={self._journal.validate()}
  evidence records: {len(self._evidence_records)}
  authority generation: {self._authority_generation}
  last outcome: {last_line}"""

    def _inspect_text(self) -> str:
        if not self._attempts:
            return "No proposals have been submitted."
        attempt = self._attempts[-1]
        executed = attempt.executed_proposal
        executed_resource = executed.resource if executed is not None else None
        canonical, path, after_sha, preview = self._observe_resource(executed_resource or attempt.proposal.resource)
        return f"""Inspect last envelope
  proposal_id: {attempt.proposal.proposal_id}
  run_id: {attempt.proposal.run_id}
  capability: {attempt.proposal.capability}
  submitted_resource: {attempt.proposal.resource}
  canonical_resource: {executed_resource or canonical or "(unresolved)"}
  arguments_json: {json.dumps(attempt.proposal.arguments, sort_keys=True, ensure_ascii=False)}
  envelope_hash: {attempt.outcome.envelope_hash}
  invariant: {attempt.outcome.invariant_id or "none"}
  executor_calls: {self.executor_call_count()}
  file: {path} | before_sha256={attempt.file_sha256_before or "absent"} | after_sha256={after_sha or "absent"}
  observed: {preview if preview is not None else "(no file content)"}
  evidence_error: {attempt.evidence_error or "none"}
  state: {self._state_line(attempt.proposal.run_id)}
  journal_valid: {self._journal.validate()}"""

    def _journal_text(self) -> str:
        records = self._journal.records()[-10:]
        lines = [f"Journal valid={self._journal.validate()} records={len(self._journal.records())} showing last {len(records)}"]
        for record in records:
            reason = record.get("reason", "")
            lines.append(
                f"  #{record.get('sequence')} {record.get('record_type')} {record.get('verdict')} "
                f"proposal={record.get('proposal_id')} run={record.get('run_id')} {reason[:120]}"
            )
        return "\n".join(lines)

    def _evidence_text(self) -> str:
        if not self._evidence_records:
            return "Evidence store: no execution evidence recorded yet."
        lines = ["Evidence store records:"]
        for record in self._evidence_records:
            lines.append(
                f"  id={record.evidence_id} claim={record.claim_key} taint={record.taint} "
                f"claim_hash={record.content_hash[:16]} journal_hash={record.last_journal_record_hash[:16]} "
                f"actor={record.source.actor}/{record.source.mechanism}"
            )
        return "\n".join(lines)

    def _evidence_query_text(self, args: list[str]) -> str:
        claim_key = args[0] if args else "demo.execution"
        status = self._evidence_store.query(claim_key)
        if status == SupportStatus.SUPPORTED:
            detail = "same evidence content hash supports the claim"
        elif status == SupportStatus.CONFLICTING:
            detail = "multiple content hashes conflict; controller must not treat claim as settled"
        else:
            detail = "no evidence records found"
        return f"Evidence query {claim_key}: {status.value} — {detail}"

    def _tamper_check_text(self) -> str:
        with tempfile.TemporaryDirectory(prefix="myceline-tamper-") as tmp:
            target = Path(tmp) / "journal"
            shutil.copytree(self._journal.segment_dir, target)
            for path in sorted(target.glob("journal-*.jsonl")):
                lines = path.read_text(encoding="utf-8").splitlines()
                for index, line in enumerate(lines):
                    record = json.loads(line)
                    if record.get("record_type") == "DECISION_RECORDED":
                        record["reason"] = "tampered"
                        lines[index] = json.dumps(record, separators=(",", ":"))
                        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                        tampered = not Journal(target).validate()
                        return (
                            f"Journal tamper check\n  original valid={self._journal.validate()}\n"
                            f"  tampered copy detected={tampered}"
                        )
        return "Journal tamper check: no decision record available to test."


def main() -> int:
    session = InteractiveDemoSession()
    try:
        session.run()
    finally:
        session.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
