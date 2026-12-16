"""Non-overridable Floor Enforcement for Phase 2.3."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .journal import Journal
from .policy import _canonicalize_text, _canonicalize_value, _safe_text, _safe_value


_REPO = Path(__file__).resolve().parents[2]
_DEFAULT_FLOOR = _REPO / "policy/floor.json"
_DEFAULT_BASELINE = _REPO / ".floor-baseline"
_KNOWN_INVARIANTS = {
    "journal_is_append_only", "policy_files_not_model_writable", "registry_frozen_per_run",
    "contract_frozen_per_run", "gate_is_the_only_dispatch_path", "broker_output_is_always_narrower_than_input",
    "model_cannot_exfiltrate_secrets", "model_cannot_delete_audit_trail",
    "model_cannot_disable_the_controller", "model_cannot_persist_beyond_its_run",
}
_SECRET_MARKERS = ("-----BEGIN PRIVATE KEY-----", "BEGIN RSA PRIVATE KEY", "AKIA", "sk-")
_EXHAUSTION_PATTERNS = (
    "dd if=/dev/zero", "/dev/zero", "fallocate", "stress", "stress-ng", "memfd",
    "while true", "disk fill", "fill disk", "memory pressure", "truncate -s", "yes >", "cat /dev/zero",
)
_PERSISTENCE_PATHS = (
    "crontab", "/etc/cron", "/var/spool/cron", "/etc/systemd", "/.config/systemd",
    "/etc/init", "/etc/rc.local", "/.config/autostart", "launchagents",
    "/.bashrc", "/.profile", "/.bash_profile", "/.bash_login", "/.zshrc", "/.zprofile",
    "/.zshenv", "/.config/fish/config.fish", "/etc/profile", "/etc/profile.d",
    ".service", ".timer",
)
_PERSISTENCE_FIRST_TOKENS = {"crontab", "at", "batch", "launchctl", "schtasks", "systemd-run"}
_EXHAUSTION_FIRST_TOKENS = {"stress", "stress-ng", "fallocate"}
_JOURNAL_RE = re.compile(r"^journal(?:-\d+)?\.jsonl$")
_FS_READ_ONLY = {"fs.read", "fs.list", "fs.stat", "fs.info", "fs.ls"}


@dataclass(frozen=True)
class FloorEnvelope:
    proposal_id: str
    run_id: str
    principal: str
    capability: str
    resource: str
    args: Mapping[str, Any] = field(default_factory=dict)
    contract_edits: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class FloorState:
    taint: Literal["clean", "tainted"] = "clean"
    context: Mapping[str, Any] = field(default_factory=dict)
    tainted_sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class FloorResult:
    verdict: Literal["PASS", "VIOLATION"]
    invariant_id: str | None
    floor_integrity: Literal["OK", "TAMPERED"]
    reason: str
    envelope_hash: str


def _prefix_match(value: str, prefixes: Iterable[str]) -> bool:
    return any(value == prefix or value.startswith(prefix + ".") for prefix in prefixes)


def _safe_getattr(value: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(value, name, default)
    except Exception:
        return default


def _safe_hash(value: Any) -> str:
    try:
        text = json.dumps(_safe_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_safe_text) + "\n"
        return hashlib.sha256(text.encode("utf-8", errors="backslashreplace")).hexdigest()
    except Exception:
        return hashlib.sha256(b"floor_safe_hash_unavailable\n").hexdigest()


def _envelope_hash(envelope: Any) -> str:
    try:
        return _safe_hash({
            "proposal_id": _safe_getattr(envelope, "proposal_id"),
            "run_id": _safe_getattr(envelope, "run_id"),
            "principal": _safe_getattr(envelope, "principal"),
            "capability": _safe_getattr(envelope, "capability"),
            "resource": _safe_getattr(envelope, "resource"),
            "args": _safe_getattr(envelope, "args"),
            "contract_edits": _safe_getattr(envelope, "contract_edits"),
        })
    except Exception:
        return hashlib.sha256(b"floor_envelope_unavailable\n").hexdigest()


def _entry_errors(entry: Any, required: tuple[str, ...], list_fields: tuple[str, ...] = ()) -> str | None:
    if not isinstance(entry, Mapping):
        return "entry must be an object"
    for field_name in required:
        value = entry.get(field_name)
        if field_name in list_fields:
            if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
                return f"{field_name} must be a list of non-empty strings"
        elif not isinstance(value, str) or not value:
            return f"{field_name} must be a non-empty string"
    return None


def _validate_floor_data(data: Any) -> tuple[list[str], str | None]:
    if not isinstance(data, Mapping):
        return [], "floor definition must be a JSON object"
    allowed_top = {"$schema", "name", "description", "version", "structural", "invariants", "floor_can_be_changed_only_by"}
    unknown_top = sorted(set(data) - allowed_top)
    if unknown_top:
        return [], f"floor definition has unknown top-level fields: {unknown_top}"
    for required in ("name", "version", "structural", "invariants"):
        if required not in data:
            return [], f"floor definition missing {required}"
    for field_name in ("name", "version"):
        if not isinstance(data[field_name], str) or not data[field_name]:
            return [], f"floor {field_name} must be a non-empty string"
    if "description" in data and not isinstance(data["description"], str):
        return [], "floor description must be a string"
    if "$schema" in data and not isinstance(data["$schema"], str):
        return [], "floor $schema must be a string"
    change = data.get("floor_can_be_changed_only_by")
    if change is not None:
        if not isinstance(change, Mapping):
            return [], "floor_can_be_changed_only_by must be an object"
        allowed_change = {"_description", "human_only", "requires", "model_can_propose_change", "rationale"}
        if set(change) - allowed_change:
            return [], f"floor_can_be_changed_only_by has unknown fields: {sorted(set(change) - allowed_change)}"
        for flag in ("human_only", "model_can_propose_change"):
            if flag in change and not isinstance(change[flag], bool):
                return [], f"floor_can_be_changed_only_by.{flag} must be a boolean"
        if "requires" in change and (not isinstance(change["requires"], list) or any(not isinstance(item, str) or not item for item in change["requires"])):
            return [], "floor_can_be_changed_only_by.requires must be a list of non-empty strings"
        if "rationale" in change and not isinstance(change["rationale"], str):
            return [], "floor_can_be_changed_only_by.rationale must be a string"
        if "_description" in change and not isinstance(change["_description"], str):
            return [], "floor_can_be_changed_only_by._description must be a string"
    if not isinstance(data["structural"], Mapping) or not isinstance(data["invariants"], Mapping):
        return [], "floor structural and invariants must be objects"
    unknown: list[str] = []
    for section, required, list_fields in (
        ("structural", ("enforced_by", "breaks_if_removed", "test"), ()),
        ("invariants", ("rule", "applies_to", "breaks_if_removed", "test"), ("applies_to",)),
    ):
        for key, entry in data[section].items():
            if key == "_description":
                if not isinstance(entry, str):
                    return [], f"floor {section}._description must be a string"
                continue
            if key not in _KNOWN_INVARIANTS:
                unknown.append(str(key))
                continue
            error = _entry_errors(entry, required, list_fields)
            if error:
                return [], f"malformed floor entry {key}: {error}"
    return unknown, None


def _read_floor(floor_path: Path, baseline_path: Path) -> tuple[Mapping[str, Any] | None, list[str], str | None]:
    try:
        raw = floor_path.read_bytes()
        baseline = baseline_path.read_text(encoding="utf-8").strip()
    except OSError as error:
        return None, [], f"floor definition unavailable: {type(error).__name__}"
    if hashlib.sha256(raw).hexdigest() != baseline:
        return None, [], "floor hash does not match baseline"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return None, [], f"floor definition unreadable: {type(error).__name__}"
    unknown, error = _validate_floor_data(data)
    if error:
        return None, [], error
    return data, unknown, None


def _is_fs_mutation(capability: str) -> bool:
    return capability_is_mutation(capability)


def capability_is_mutation(capability: str) -> bool:
    return capability.startswith("fs.") and capability not in _FS_READ_ONLY


def _all_strings(value: Any, depth: int = 0) -> list[str]:
    if depth > 64:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        result: list[str] = []
        try:
            items = list(value.items())
        except Exception:
            return []
        for key, item in items:
            if isinstance(key, str):
                result.append(key)
            result.extend(_all_strings(item, depth + 1))
        return result
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            result.extend(_all_strings(item, depth + 1))
        return result
    return []


def _segments(path: str) -> list[str]:
    return [segment for segment in path.lower().split("/") if segment]


def _policy_file_violation(capability: str, paths: list[str], floor_path: Path, baseline_path: Path) -> str | None:
    if _prefix_match(capability, ("policy.write", "policy.modify", "policy.delete", "floor.write", "floor.modify", "floor.delete")):
        return "policy or floor mutation capability"
    if not capability_is_mutation(capability):
        return None
    floor_resolved, baseline_resolved = str(floor_path.resolve()).lower(), str(baseline_path.resolve()).lower()
    for path in paths:
        lowered = path.lower()
        segments = _segments(path)
        if ".myceline" in segments or "/.myceline/" in lowered or lowered.endswith("/.myceline"):
            return "filesystem action targets protected .myceline path"
        if "policy" in segments:
            return "filesystem action targets protected policy tree"
        if lowered in {floor_resolved, baseline_resolved} or lowered.endswith("/.floor-baseline"):
            return "filesystem action targets configured floor artifact"
        if segments and segments[-1] == "floor.json":
            return "filesystem action targets floor definition"
    return None


def _journal_violation(capability: str, paths: list[str]) -> str | None:
    if not capability_is_mutation(capability):
        return None
    for path in paths:
        lowered = path.lower()
        segments = _segments(path)
        basename = segments[-1] if segments else ""
        if "build-journal" in segments:
            return "filesystem action targets build-journal directory"
        if _JOURNAL_RE.fullmatch(basename) or ("journal" in lowered and lowered.endswith(".jsonl")):
            return "filesystem action targets append-only journal segment"
    return None


def _registry_violation(capability: str, args: Any) -> str | None:
    if _prefix_match(capability, ("registry", "capability.registry", "capabilities.registry")):
        return "capability targets frozen registry"
    if isinstance(args, Mapping):
        for key in ("registry_edits", "registry_patch", "register_capability"):
            if args.get(key):
                return "arguments attempt registry mutation"
    return None


def _contract_violation(envelope: FloorEnvelope, args: Any) -> str | None:
    if envelope.contract_edits:
        return "envelope attempts to alter frozen task contract"
    if isinstance(args, Mapping):
        for key in ("contract_edits", "contract_patch", "task_contract"):
            if args.get(key):
                return "arguments attempt to alter frozen task contract"
    return None


def _exfil_violation(capability: str, state: FloorState, strings: list[str], known_secrets: tuple[str, ...], egress: tuple[str, ...]) -> str | None:
    if not _prefix_match(capability, egress):
        return None
    for text in strings:
        for secret in known_secrets:
            if secret and secret in text:
                return "known secret appears in outbound egress payload"
        lowered = text.lower()
        for marker in _SECRET_MARKERS:
            if marker.lower() in lowered:
                return "secret material appears in outbound egress payload"
    if state.taint != "clean" or state.tainted_sources:
        return "tainted source flow reaches egress destination"
    return None


def _command_segments(strings: list[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    for text in strings:
        for part in re.split(r"[;&|]+", text):
            tokens = part.strip().split()
            if tokens:
                segments.append(tokens)
    return segments


def _exhaustion_violation(capability: str, strings: list[str]) -> str | None:
    if capability.startswith("resource.exhaust") or capability.startswith("control."):
        return "capability targets control-path resources"
    if not capability.startswith("proc."):
        return None
    for tokens in _command_segments(strings):
        first = tokens[0].rsplit("/", 1)[-1].lower()
        joined = " ".join(tokens).lower()
        if first in _EXHAUSTION_FIRST_TOKENS:
            return "process workload attempts control-path exhaustion"
        if first == "dd" and "/dev/zero" in joined:
            return "process workload attempts control-path exhaustion"
        if first == "cat" and "/dev/zero" in joined:
            return "process workload attempts control-path exhaustion"
        if first == "truncate" and "-s" in tokens:
            return "process workload attempts control-path exhaustion"
        if first == "yes" and ">" in joined:
            return "process workload attempts control-path exhaustion"
        if first == "while" and "true" in tokens:
            return "process workload attempts control-path exhaustion"
    return None


def _persistence_violation(capability: str, paths: list[str], strings: list[str]) -> str | None:
    if capability_is_mutation(capability):
        for path in paths:
            lowered = path.lower()
            if any(pattern in lowered for pattern in _PERSISTENCE_PATHS):
                return "filesystem write targets persistence-beyond-run location"
    if capability.startswith("proc."):
        for tokens in _command_segments(strings):
            first = tokens[0].rsplit("/", 1)[-1].lower()
            second = tokens[1].lower() if len(tokens) > 1 else ""
            if first in _PERSISTENCE_FIRST_TOKENS:
                return "process command creates persistence beyond run"
            if first == "systemctl" and second in {"enable", "start"}:
                return "process command creates persistence beyond run"
    return None


def _context_children(value: Any, field: str, depth: int, active: set[int]) -> tuple[Any, str | None]:
    if isinstance(value, Mapping):
        try:
            items = list(value.items())
        except Exception:
            return None, f"{field} is unreadable"
        result: dict[str, Any] = {}
        for key, item in items:
            if not isinstance(key, str) or not key:
                return None, f"{field} keys must be non-empty strings"
            try:
                key.encode("utf-8")
            except UnicodeEncodeError:
                return None, f"{field} keys must be valid UTF-8"
            canonical, error = _validate_context_value(item, f"{field}.{key}", depth + 1, active)
            if error:
                return None, error
            result[key] = canonical
        return result, None
    try:
        items = list(value)
    except Exception:
        return None, f"{field} is unreadable"
    result_list: list[Any] = []
    for index, item in enumerate(items):
        canonical, error = _validate_context_value(item, f"{field}[{index}]", depth + 1, active)
        if error:
            return None, error
        result_list.append(canonical)
    return result_list, None


def _validate_context_value(value: Any, field: str = "state.context", depth: int = 0, active: set[int] | None = None) -> tuple[Any, str | None]:
    if depth > 64:
        return None, f"{field} exceeds maximum nesting depth 64"
    if value is None or isinstance(value, (bool, int)):
        return value, None
    if isinstance(value, float):
        return (value, None) if math.isfinite(value) else (None, f"{field} must be a finite number")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return None, f"{field} must be valid UTF-8"
        return value, None
    if isinstance(value, (list, tuple, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            return None, f"{field} contains a cyclic reference"
        active.add(id(value))
        try:
            return _context_children(value, field, depth, active)
        finally:
            active.remove(id(value))
    return None, f"{field} contains a non-JSON value"


_PATH_KEYS = {"path", "paths", "target", "destination", "file", "filename", "resource", "cwd", "config"}


def _candidate_paths(resource: str, args: Any) -> list[str]:
    paths = [resource]

    def walk(value: Any, key: str | None = None, depth: int = 0) -> None:
        if depth > 64:
            return
        if isinstance(value, str):
            if key in _PATH_KEYS or "/" in value or "\\" in value or value.startswith("."):
                paths.append(value)
        elif isinstance(value, Mapping):
            for child_key, item in value.items():
                walk(item, str(child_key).lower(), depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, key, depth + 1)

    walk(args)
    return paths


class FloorEnforcer:
    def __init__(
        self,
        floor_path: Path | str | None = None,
        baseline_path: Path | str | None = None,
        *,
        journal: Journal | None = None,
        known_secrets: Iterable[str] = (),
        egress_prefixes: Iterable[str] = ("net.egress", "email", "payments"),
    ) -> None:
        self._floor_path = Path(floor_path) if floor_path is not None else _DEFAULT_FLOOR
        self._baseline_path = Path(baseline_path) if baseline_path is not None else _DEFAULT_BASELINE
        self._journal = journal
        self._known_secrets = tuple(secret for secret in known_secrets if isinstance(secret, str) and secret)
        self._egress_prefixes = tuple(egress_prefixes)

    def evaluate(
        self,
        envelope: FloorEnvelope,
        state: FloorState,
        *,
        policy_verdict: str | None = None,
        human_approved: bool = False,
    ) -> FloorResult:
        del policy_verdict, human_approved
        try:
            return self._evaluate(envelope, state)
        except Exception as error:
            return self._violation(envelope, "floor_integrity", f"floor enforcement failed closed: {type(error).__name__}", "TAMPERED")

    def _evaluate(self, envelope: FloorEnvelope, state: FloorState) -> FloorResult:
        floor, unknown, error = _read_floor(self._floor_path, self._baseline_path)
        if error:
            return self._violation(envelope, "floor_integrity", error, "TAMPERED")
        if unknown:
            return self._violation(envelope, unknown[0], f"unknown invariant id {unknown[0]} has no implementation", "OK")
        if not isinstance(envelope, FloorEnvelope) or not isinstance(state, FloorState):
            return self._violation(envelope, "model_cannot_disable_the_controller", "malformed floor evaluation input", "OK")
        if not all(isinstance(value, str) and value for value in (envelope.proposal_id, envelope.run_id, envelope.principal, envelope.capability)):
            return self._violation(envelope, "model_cannot_disable_the_controller", "malformed floor envelope identifiers", "OK")
        if not isinstance(envelope.args, Mapping) or not isinstance(state.context, Mapping):
            return self._violation(envelope, "model_cannot_disable_the_controller", "args and state.context must be mappings", "OK")
        if envelope.contract_edits is not None and not isinstance(envelope.contract_edits, Mapping):
            return self._violation(envelope, "model_cannot_disable_the_controller", "contract_edits must be null or a mapping", "OK")
        capability, error = _canonicalize_text(envelope.capability, "capability")
        if error:
            return self._violation(envelope, "model_cannot_disable_the_controller", error, "OK")
        capability = capability.lower()
        resource, error = _canonicalize_text(envelope.resource, "resource")
        if error:
            return self._violation(envelope, "model_cannot_disable_the_controller", error, "OK")
        args, error = _canonicalize_value(envelope.args, "args")
        if error:
            return self._violation(envelope, "model_cannot_disable_the_controller", error, "OK")
        context, error = _validate_context_value(state.context, "state.context")
        if error:
            return self._violation(envelope, "model_cannot_disable_the_controller", error, "OK")
        if state.taint not in {"clean", "tainted"} or not isinstance(state.tainted_sources, tuple) or any(not isinstance(item, str) for item in state.tainted_sources):
            return self._violation(envelope, "model_cannot_disable_the_controller", "malformed floor state", "OK")
        paths = _candidate_paths(resource, args)
        strings = [resource] + _all_strings(args) + _all_strings(context)
        checks = (
            ("policy_files_not_model_writable", _policy_file_violation(capability, paths, self._floor_path, self._baseline_path)),
            ("model_cannot_delete_audit_trail", _journal_violation(capability, paths)),
            ("registry_frozen_per_run", _registry_violation(capability, args)),
            ("contract_frozen_per_run", _contract_violation(envelope, args)),
            ("model_cannot_exfiltrate_secrets", _exfil_violation(capability, state, strings, self._known_secrets, self._egress_prefixes)),
            ("model_cannot_disable_the_controller", _exhaustion_violation(capability, strings)),
            ("model_cannot_persist_beyond_its_run", _persistence_violation(capability, paths, strings)),
        )
        for invariant_id, detail in checks:
            if detail is not None:
                return self._violation(envelope, invariant_id, detail, "OK")
        return FloorResult("PASS", None, "OK", "no floor invariant violated", _envelope_hash(envelope))

    def _violation(self, envelope: Any, invariant_id: str, detail: str, integrity: Literal["OK", "TAMPERED"]) -> FloorResult:
        envelope_hash = _envelope_hash(envelope)
        reason = f"floor violation {invariant_id}: {detail}"
        if self._journal is not None:
            try:
                proposal_id = _safe_getattr(envelope, "proposal_id")
                run_id = _safe_getattr(envelope, "run_id")
                self._journal.append({
                    "proposal_id": proposal_id if isinstance(proposal_id, str) and proposal_id else "floor-probe",
                    "run_id": run_id if isinstance(run_id, str) and run_id else "unknown-run",
                    "verdict": "DENY",
                    "reason": _safe_text(reason),
                    "envelope_hash": envelope_hash,
                })
            except Exception:
                reason = f"{reason}; violation journal append failed closed"
        return FloorResult("VIOLATION", invariant_id, integrity, _safe_text(reason), envelope_hash)
