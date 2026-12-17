"""Phase 3.1 credential Broker and durable Gate authority handoff."""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Protocol

from .canonical import (
    ENVELOPE_SCHEMA_VERSION,
    LEGACY_ENVELOPE_SCHEMA_VERSION,
    canonical_json_bytes,
    payload_digest,
    result_digest,
    result_projection,
    scope_sha256,
)
from .inventories import SecretInventory, SecretOutputScanner
from .journal import Journal
from .policy import _parse_utc

_CREDENTIAL_REF_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_AUTHORIZATION_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_TTL_SECONDS = 300
_DEFAULT_TTL_SECONDS = 30
_MAX_PAYLOAD_BYTES = 65_536
_MAX_PAYLOAD_DEPTH = 16
_TOKEN_STATUSES = {"ISSUED", "ADMITTED", "REVOKED", "EXPIRED", "FINISHED"}


class BrokerError(RuntimeError):
    """Base Broker failure."""


class BrokerDenied(BrokerError):
    """Fail-closed denial with a safe reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class BrokerAlreadyRunning(BrokerError):
    """A second Broker instance attempted to own the same state root."""


class SecretValue:
    """Non-serializable secret wrapper; repr/str never reveal raw material."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("SecretValue requires a string")
        self._value = value

    def __repr__(self) -> str:
        return "SecretValue(<redacted>)"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("SecretValue is not serializable")

    def __getstate__(self) -> Any:
        raise TypeError("SecretValue is not serializable")

    def use(self, operation: Callable[[str], Any]) -> Any:
        if not callable(operation):
            raise TypeError("operation must be callable")
        return operation(self._value)

    def _reveal_for_broker(self) -> str:
        return self._value


class CredentialAccess:
    """Only credential-release surface handed to a registered trusted callback."""

    __slots__ = ("_secret",)

    def __init__(self, secret: SecretValue) -> None:
        self._secret = secret

    def use(self, operation: Callable[[SecretValue], Any]) -> Any:
        if not callable(operation):
            raise TypeError("operation must be callable")
        return operation(self._secret)

    def __repr__(self) -> str:
        return "CredentialAccess(<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True)
class CredentialGrant:
    credential_ref: str
    secret: SecretValue
    capability: str
    resource: str
    destination: str | None
    audience: str
    max_uses: int
    expires_at_utc: datetime
    generation: int


@dataclass(frozen=True)
class CredentialStatus:
    live: bool
    revoked: bool
    generation: int
    expires_at_utc: datetime


class CredentialProvider(Protocol):
    def fetch(self, credential_ref: str) -> CredentialGrant: ...

    def status(self, credential_ref: str) -> CredentialStatus: ...


@dataclass(frozen=True)
class AdapterRegistration:
    adapter_id: str
    capability: str
    callback: Callable[..., Any]
    credential_ref: str = ""
    egress: bool = False
    credential_selection: str = "fixed_ref"


class AdapterRegistry:
    """Human-reviewed exact capability/audience/callback registration."""

    def __init__(self, registrations: Iterable[AdapterRegistration]) -> None:
        by_id: dict[str, AdapterRegistration] = {}
        by_capability: dict[str, AdapterRegistration] = {}
        for registration in registrations:
            if not isinstance(registration, AdapterRegistration):
                raise BrokerError("adapter registration must be AdapterRegistration")
            if not _valid_utf8_text(registration.adapter_id):
                raise BrokerError("adapter_id must be non-empty UTF-8 text")
            if not _valid_utf8_text(registration.capability):
                raise BrokerError("capability must be non-empty UTF-8 text")
            if not callable(registration.callback):
                raise BrokerError("callback must be callable")
            if registration.credential_selection not in {"fixed_ref", "scoped_exact"}:
                raise BrokerError("credential_selection is invalid")
            if registration.credential_selection == "fixed_ref" and not _CREDENTIAL_REF_RE.fullmatch(registration.credential_ref):
                raise BrokerError("credential_ref is invalid")
            if registration.credential_selection == "scoped_exact" and registration.credential_ref and not _CREDENTIAL_REF_RE.fullmatch(registration.credential_ref):
                raise BrokerError("credential_ref is invalid")
            if not isinstance(registration.egress, bool):
                raise BrokerError("egress must be boolean")
            if registration.adapter_id in by_id or registration.capability in by_capability:
                raise BrokerError("duplicate adapter registration")
            by_id[registration.adapter_id] = registration
            by_capability[registration.capability] = registration
        self._by_id = by_id
        self._by_capability = by_capability

    def for_capability(self, capability: str) -> AdapterRegistration | None:
        return self._by_capability.get(capability)

    def for_audience(self, audience: str) -> AdapterRegistration | None:
        return self._by_id.get(audience)

    def verify_callback(self, audience: str, callback: Callable[..., Any]) -> AdapterRegistration | None:
        registration = self._by_id.get(audience)
        if registration is None or callback is not registration.callback:
            return None
        return registration


@dataclass(frozen=True)
class GateDispatchAuthorization:
    authorization_id: str
    authorization_hash: str
    envelope_hash: str
    dispatch_owner: str
    run_id: str
    request_id: str
    principal: str
    policy_version: str
    capability: str
    resource: str
    destination: str | None
    audience: str
    verdict_hash: str
    approval_hash: str | None
    authorization_deadline: str | None
    state_version: int
    issued_at_utc: str


@dataclass(frozen=True)
class FrozenAuthorizedEnvelope:
    authorization_id: str
    authorization_hash: str
    envelope_hash: str
    proposal_id: str
    run_id: str
    principal: str
    capability: str
    resource: str
    arguments_json: str
    destination: str | None
    contract_id: str
    allowed_phases: tuple[str, ...]
    allowed_capabilities: tuple[str, ...]
    policy_version: str
    expected_state: str
    state_version: int
    risk_threshold: int
    request_id: str
    floor_taint: str
    floor_context_json: str
    floor_tainted_sources: tuple[str, ...]
    grants_json: str | None
    approval_hash: str | None
    audience: str
    canonicalization_profile: str | None = None
    schema_version: str = LEGACY_ENVELOPE_SCHEMA_VERSION

    def to_json(self) -> str:
        data = asdict(self)
        data["allowed_phases"] = list(self.allowed_phases)
        data["allowed_capabilities"] = list(self.allowed_capabilities)
        data["floor_tainted_sources"] = list(self.floor_tainted_sources)
        return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    @classmethod
    def from_json(cls, text: str) -> "FrozenAuthorizedEnvelope":
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("frozen envelope must be an object")
        return cls(
            authorization_id=data["authorization_id"],
            authorization_hash=data["authorization_hash"],
            envelope_hash=data["envelope_hash"],
            proposal_id=data["proposal_id"],
            run_id=data["run_id"],
            principal=data["principal"],
            capability=data["capability"],
            resource=data["resource"],
            arguments_json=data["arguments_json"],
            destination=data.get("destination"),
            contract_id=data["contract_id"],
            allowed_phases=tuple(data["allowed_phases"]),
            allowed_capabilities=tuple(data["allowed_capabilities"]),
            policy_version=data["policy_version"],
            expected_state=data["expected_state"],
            state_version=data["state_version"],
            risk_threshold=data["risk_threshold"],
            request_id=data["request_id"],
            floor_taint=data["floor_taint"],
            floor_context_json=data["floor_context_json"],
            floor_tainted_sources=tuple(data["floor_tainted_sources"]),
            grants_json=data.get("grants_json"),
            approval_hash=data.get("approval_hash"),
            audience=data["audience"],
            canonicalization_profile=data.get("canonicalization_profile"),
            schema_version=data.get("schema_version", LEGACY_ENVELOPE_SCHEMA_VERSION),
        )


def authorization_hash(authorization: GateDispatchAuthorization) -> str:
    payload = asdict(authorization)
    payload.pop("authorization_hash", None)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_envelope_hash(envelope: FrozenAuthorizedEnvelope) -> str:
    payload = {
        "schema": envelope.schema_version,
        "proposal_id": envelope.proposal_id,
        "run_id": envelope.run_id,
        "principal": envelope.principal,
        "capability": envelope.capability,
        "resource": envelope.resource,
        "destination": envelope.destination,
        "arguments_json": envelope.arguments_json,
        "contract_id": envelope.contract_id,
        "allowed_phases": list(envelope.allowed_phases),
        "allowed_capabilities": list(envelope.allowed_capabilities),
        "policy_version": envelope.policy_version,
        "expected_state": envelope.expected_state,
        "state_version": envelope.state_version,
        "risk_threshold": envelope.risk_threshold,
        "request_id": envelope.request_id,
        "floor_state": {
            "taint": envelope.floor_taint,
            "context_json": envelope.floor_context_json,
            "tainted_sources": list(envelope.floor_tainted_sources),
        },
        "grants_json": envelope.grants_json,
    }
    if envelope.schema_version == ENVELOPE_SCHEMA_VERSION:
        payload["canonicalization_profile"] = envelope.canonicalization_profile
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class MintClaim:
    authorization_id: str
    authorization_hash: str
    envelope_hash: str
    broker_epoch: str
    minted_at_utc: str
    envelope: FrozenAuthorizedEnvelope


@dataclass(frozen=True)
class AuthorizationStatus:
    valid: bool
    reason_code: str


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _valid_utf8_text(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _safe_authorization_id(value: Any) -> str | None:
    return value if isinstance(value, str) and _AUTHORIZATION_ID_RE.fullmatch(value) else None


def _safe_token_hash(value: Any) -> str | None:
    return value if isinstance(value, str) and _SHA256_RE.fullmatch(value) else None


def _safe_credential_ref(value: Any) -> str | None:
    return value if isinstance(value, str) and _CREDENTIAL_REF_RE.fullmatch(value) else None


def _safe_reason_code(value: Any) -> str:
    return value if isinstance(value, str) and _REASON_CODE_RE.fullmatch(value) else "unknown"


class GateAuthority:
    """Durable Gate-owned dispatch authorization and canonical envelope store."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        policy_version_provider: Callable[[], str] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._policy_version_provider = policy_version_provider
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        conn = self._connect()
        try:
            self.ensure_schema(conn)
        finally:
            conn.close()

    @staticmethod
    def ensure_schema(conn: sqlite3.Connection) -> None:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS gate_dispatch_authorizations (
                authorization_id TEXT PRIMARY KEY,
                authorization_hash TEXT NOT NULL,
                envelope_hash TEXT NOT NULL,
                dispatch_owner TEXT NOT NULL,
                run_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                principal TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                capability TEXT NOT NULL,
                resource TEXT NOT NULL,
                destination TEXT,
                audience TEXT NOT NULL,
                verdict_hash TEXT NOT NULL,
                approval_hash TEXT,
                authorization_deadline TEXT,
                state_version INTEGER NOT NULL,
                issued_at_utc TEXT NOT NULL,
                mint_status TEXT NOT NULL DEFAULT 'ISSUED',
                broker_epoch TEXT,
                minted_at_utc TEXT
            )"""
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS gate_dispatch_envelopes (authorization_id TEXT PRIMARY KEY, envelope_json TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_gate_dispatch_auth_envelope ON gate_dispatch_authorizations(envelope_hash)"
        )

    def bind_live_authority(
        self,
        *,
        policy_version_provider: Callable[[], str],
        clock: Callable[[], datetime],
    ) -> None:
        self._policy_version_provider = policy_version_provider
        self._clock = clock

    def _connect(self, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or not 1 <= busy_timeout_ms <= 5000:
            raise ValueError("busy_timeout_ms must be an integer from 1 to 5000")
        conn = sqlite3.connect(str(self.db_path), timeout=busy_timeout_ms / 1000.0, isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
        return conn

    @staticmethod
    def _row_to_authorization(row: tuple[Any, ...]) -> GateDispatchAuthorization:
        return GateDispatchAuthorization(
            authorization_id=row[0], authorization_hash=row[1], envelope_hash=row[2],
            dispatch_owner=row[3], run_id=row[4], request_id=row[5], principal=row[6],
            policy_version=row[7], capability=row[8], resource=row[9], destination=row[10],
            audience=row[11], verdict_hash=row[12], approval_hash=row[13],
            authorization_deadline=row[14], state_version=row[15], issued_at_utc=row[16],
        )

    @staticmethod
    def _row_integrity_ok(row: tuple[Any, ...]) -> bool:
        try:
            authorization = GateAuthority._row_to_authorization(row)
            return authorization_hash(authorization) == row[1]
        except Exception:
            return False

    @staticmethod
    def _envelope_matches_authorization(envelope: FrozenAuthorizedEnvelope, authorization: GateDispatchAuthorization) -> bool:
        return (
            envelope.authorization_id == authorization.authorization_id
            and envelope.authorization_hash == authorization.authorization_hash
            and envelope.envelope_hash == authorization.envelope_hash
            and envelope.run_id == authorization.run_id
            and envelope.request_id == authorization.request_id
            and envelope.principal == authorization.principal
            and envelope.policy_version == authorization.policy_version
            and envelope.capability == authorization.capability
            and envelope.resource == authorization.resource
            and envelope.destination == authorization.destination
            and envelope.approval_hash == authorization.approval_hash
            and envelope.audience == authorization.audience
            and envelope.state_version == authorization.state_version
        )

    def record_authorization(self, conn: sqlite3.Connection, authorization: GateDispatchAuthorization,
                             envelope: FrozenAuthorizedEnvelope) -> None:
        if not _AUTHORIZATION_ID_RE.fullmatch(authorization.authorization_id):
            raise BrokerDenied("invalid_authorization_id")
        if authorization.authorization_hash != authorization_hash(authorization):
            raise BrokerDenied("authorization_hash_mismatch")
        if authorization.envelope_hash != compute_envelope_hash(envelope):
            raise BrokerDenied("envelope_hash_mismatch")
        if not self._envelope_matches_authorization(envelope, authorization):
            raise BrokerDenied("authorization_envelope_mismatch")
        conn.execute(
            "INSERT INTO gate_dispatch_authorizations (authorization_id, authorization_hash, envelope_hash, "
            "dispatch_owner, run_id, request_id, principal, policy_version, capability, resource, destination, "
            "audience, verdict_hash, approval_hash, authorization_deadline, state_version, issued_at_utc, "
            "mint_status, broker_epoch, minted_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                authorization.authorization_id, authorization.authorization_hash, authorization.envelope_hash,
                authorization.dispatch_owner, authorization.run_id, authorization.request_id,
                authorization.principal, authorization.policy_version, authorization.capability,
                authorization.resource, authorization.destination, authorization.audience,
                authorization.verdict_hash, authorization.approval_hash, authorization.authorization_deadline,
                authorization.state_version, authorization.issued_at_utc, "ISSUED", None, None,
            ),
        )
        conn.execute(
            "INSERT INTO gate_dispatch_envelopes (authorization_id, envelope_json) VALUES (?, ?)",
            (authorization.authorization_id, envelope.to_json()),
        )

    def _fetch_authorization(self, conn: sqlite3.Connection, authorization_id: str) -> tuple[Any, ...] | None:
        return conn.execute(
            "SELECT authorization_id, authorization_hash, envelope_hash, dispatch_owner, run_id, request_id, principal, "
            "policy_version, capability, resource, destination, audience, verdict_hash, approval_hash, "
            "authorization_deadline, state_version, issued_at_utc, mint_status, broker_epoch, minted_at_utc "
            "FROM gate_dispatch_authorizations WHERE authorization_id = ?",
            (authorization_id,),
        ).fetchone()

    @staticmethod
    def _binding_value(binding: Any, field: str) -> Any:
        if isinstance(binding, Mapping):
            return binding.get(field)
        return getattr(binding, field, None)

    @staticmethod
    def _is_run_active_conn(conn: sqlite3.Connection, run_id: str) -> bool:
        try:
            row = conn.execute("SELECT state_json FROM state_objects WHERE object_id = ?", (run_id,)).fetchone()
            if row is None:
                return False
            phase = str(json.loads(row[0]).get("phase", "")).lower()
            return phase not in {"committed", "closed", "cancelled", "failed", "aborted"}
        except Exception:
            return False

    def _now_utc(self) -> datetime:
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise BrokerDenied("clock_invalid")
        return now.astimezone(timezone.utc)

    def claim_mint(self, authorization_id: str, expected_binding: Any, broker_epoch: str) -> MintClaim:
        if not isinstance(authorization_id, str) or not _AUTHORIZATION_ID_RE.fullmatch(authorization_id) or not isinstance(broker_epoch, str) or not broker_epoch:
            raise BrokerDenied("invalid_mint_request")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._fetch_authorization(conn, authorization_id)
            if row is None:
                raise BrokerDenied("authorization_unavailable")
            if not self._row_integrity_ok(row):
                raise BrokerDenied("authorization_hash_mismatch")
            if row[17] != "ISSUED":
                raise BrokerDenied("authorization_already_minted")
            envelope_hash, dispatch_owner = row[2], row[3]
            claim = conn.execute(
                "SELECT owner, status FROM gate_dispatch_claims WHERE envelope_hash = ?", (envelope_hash,)
            ).fetchone()
            if claim is None or claim[0] != dispatch_owner or claim[1] != "ACCEPTED":
                raise BrokerDenied("gate_claim_not_accepted")
            try:
                policy_version = self.current_policy_version()
            except Exception as error:
                raise BrokerDenied("policy_version_unavailable") from error
            if policy_version != row[7]:
                raise BrokerDenied("policy_version_mismatch")
            if not self._is_run_active_conn(conn, row[4]):
                raise BrokerDenied("run_inactive")
            expected = {
                "authorization_id": row[0], "authorization_hash": row[1], "envelope_hash": row[2],
                "dispatch_owner": row[3], "run_id": row[4], "request_id": row[5], "principal": row[6],
                "policy_version": row[7], "capability": row[8], "resource": row[9], "destination": row[10],
                "audience": row[11], "verdict_hash": row[12], "approval_hash": row[13],
                "authorization_deadline": row[14], "state_version": row[15], "issued_at_utc": row[16],
            }
            for field, value in expected.items():
                if self._binding_value(expected_binding, field) != value:
                    raise BrokerDenied("binding_mismatch")
            now = self._now_utc()
            if row[14]:
                deadline = _parse_utc(row[14])
                if deadline is None or now >= deadline:
                    raise BrokerDenied("authorization_expired")
            minted_at = _format_utc(now)
            cursor = conn.execute(
                "UPDATE gate_dispatch_authorizations SET mint_status='MINTED', broker_epoch=?, minted_at_utc=? "
                "WHERE authorization_id=? AND mint_status='ISSUED'",
                (broker_epoch, minted_at, authorization_id),
            )
            if cursor.rowcount != 1:
                raise BrokerDenied("authorization_already_minted")
            env_row = conn.execute(
                "SELECT envelope_json FROM gate_dispatch_envelopes WHERE authorization_id = ?", (authorization_id,)
            ).fetchone()
            if env_row is None:
                raise BrokerDenied("authorized_envelope_unavailable")
            envelope = FrozenAuthorizedEnvelope.from_json(env_row[0])
            authorization = self._row_to_authorization(row)
            if compute_envelope_hash(envelope) != envelope_hash or not self._envelope_matches_authorization(envelope, authorization):
                raise BrokerDenied("envelope_hash_mismatch")
            conn.execute("COMMIT")
            return MintClaim(row[0], row[1], row[2], broker_epoch, minted_at, envelope)
        except BrokerDenied:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        except Exception as error:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise BrokerDenied("claim_mint_failed") from error
        finally:
            conn.close()

    def authorized_envelope(self, authorization_id: str, broker_epoch: str) -> FrozenAuthorizedEnvelope:
        if not isinstance(authorization_id, str) or not _AUTHORIZATION_ID_RE.fullmatch(authorization_id):
            raise BrokerDenied("authorized_envelope_unavailable")
        conn = self._connect()
        try:
            row = self._fetch_authorization(conn, authorization_id)
            if row is None or row[17] != "MINTED" or row[18] != broker_epoch:
                raise BrokerDenied("authorized_envelope_unavailable")
            if not self._row_integrity_ok(row):
                raise BrokerDenied("authorization_hash_mismatch")
            claim = conn.execute(
                "SELECT owner, status FROM gate_dispatch_claims WHERE envelope_hash = ?", (row[2],)
            ).fetchone()
            if claim is None or claim[0] != row[3] or claim[1] != "ACCEPTED":
                raise BrokerDenied("gate_claim_not_accepted")
            env_row = conn.execute(
                "SELECT envelope_json FROM gate_dispatch_envelopes WHERE authorization_id = ?", (authorization_id,)
            ).fetchone()
            if env_row is None:
                raise BrokerDenied("authorized_envelope_unavailable")
            envelope = FrozenAuthorizedEnvelope.from_json(env_row[0])
            authorization = self._row_to_authorization(row)
            if compute_envelope_hash(envelope) != row[2] or not self._envelope_matches_authorization(envelope, authorization):
                raise BrokerDenied("envelope_hash_mismatch")
            return envelope
        finally:
            conn.close()

    def verify_authorization(self, authorization: GateDispatchAuthorization, binding: Any) -> AuthorizationStatus:
        if not isinstance(authorization, GateDispatchAuthorization):
            return AuthorizationStatus(False, "invalid_authorization")
        if not _AUTHORIZATION_ID_RE.fullmatch(authorization.authorization_id):
            return AuthorizationStatus(False, "invalid_authorization")
        conn = self._connect()
        try:
            row = self._fetch_authorization(conn, authorization.authorization_id)
            if row is None:
                return AuthorizationStatus(False, "authorization_unavailable")
            if not self._row_integrity_ok(row):
                return AuthorizationStatus(False, "authorization_hash_mismatch")
            if authorization_hash(authorization) != authorization.authorization_hash or authorization.authorization_hash != row[1]:
                return AuthorizationStatus(False, "authorization_hash_mismatch")
            fields = (
                "authorization_id", "authorization_hash", "envelope_hash", "dispatch_owner", "run_id",
                "request_id", "principal", "policy_version", "capability", "resource", "destination",
                "audience", "verdict_hash", "approval_hash", "authorization_deadline", "state_version",
                "issued_at_utc",
            )
            for index, field in enumerate(fields):
                if getattr(authorization, field) != row[index]:
                    return AuthorizationStatus(False, "authorization_mismatch")
                if self._binding_value(binding, field) != row[index]:
                    return AuthorizationStatus(False, "binding_mismatch")
            claim = conn.execute(
                "SELECT owner, status FROM gate_dispatch_claims WHERE envelope_hash = ?", (row[2],)
            ).fetchone()
            if claim is None or claim[0] != row[3] or claim[1] != "ACCEPTED":
                return AuthorizationStatus(False, "gate_claim_not_accepted")
            try:
                policy_version = self.current_policy_version()
            except Exception:
                return AuthorizationStatus(False, "policy_version_unavailable")
            if policy_version != row[7]:
                return AuthorizationStatus(False, "policy_version_mismatch")
            if not self._is_run_active_conn(conn, row[4]):
                return AuthorizationStatus(False, "run_inactive")
            if row[14]:
                deadline = _parse_utc(row[14])
                try:
                    now = self._now_utc()
                except BrokerDenied as error:
                    return AuthorizationStatus(False, error.reason_code)
                if deadline is None or now >= deadline:
                    return AuthorizationStatus(False, "authorization_expired")
            return AuthorizationStatus(True, "ok")
        except Exception:
            return AuthorizationStatus(False, "authorization_verification_failed")
        finally:
            conn.close()

    def is_run_active(self, run_id: str) -> bool:
        if not isinstance(run_id, str) or not run_id:
            return False
        conn = self._connect()
        try:
            return self._is_run_active_conn(conn, run_id)
        finally:
            conn.close()

    def current_policy_version(self) -> str:
        if self._policy_version_provider is None:
            return "v1"
        return self._policy_version_provider()


@dataclass(frozen=True)
class BrokerBinding:
    authorization_id: str
    authorization_hash: str
    envelope_hash: str
    dispatch_owner: str
    run_id: str
    request_id: str
    principal: str
    policy_version: str
    capability: str
    resource: str
    destination: str | None
    audience: str
    verdict_hash: str
    approval_hash: str | None
    authorization_deadline: str | None
    state_version: int
    issued_at_utc: str
    credential_ref: str
    credential_generation: int


@dataclass(frozen=True)
class AuthorizedRequest:
    proposal_id: str
    run_id: str
    principal: str
    capability: str
    resource: str
    destination: str | None
    arguments_json: str
    envelope_hash: str
    authorization_id: str
    policy_version: str
    canonicalization_profile: str = ""
    schema_version: str = LEGACY_ENVELOPE_SCHEMA_VERSION

    @property
    def arguments(self) -> dict[str, Any]:
        return json.loads(self.arguments_json)


class BrokerToken:
    """Opaque high-entropy single-use token; repr/str are redacted."""

    __slots__ = (
        "_value", "token_hash", "authorization_id", "envelope_hash", "broker_epoch", "expires_at_utc",
        "audience", "credential_ref", "credential_generation",
    )

    def __init__(self, value: str, token_hash: str, authorization_id: str, envelope_hash: str, broker_epoch: str,
                 expires_at_utc: datetime, audience: str, credential_ref: str, credential_generation: int) -> None:
        self._value = value
        self.token_hash = token_hash
        self.authorization_id = authorization_id
        self.envelope_hash = envelope_hash
        self.broker_epoch = broker_epoch
        self.expires_at_utc = expires_at_utc
        self.audience = audience
        self.credential_ref = credential_ref
        self.credential_generation = credential_generation

    def __repr__(self) -> str:
        return "BrokerToken(<redacted>)"

    __str__ = __repr__

    def _raw_for_broker(self) -> str:
        return self._value

    def __getstate__(self) -> Any:
        raise TypeError("BrokerToken is not serializable")

    def __setstate__(self, state: Any) -> None:
        raise TypeError("BrokerToken is not serializable")

    def __reduce__(self) -> Any:
        raise TypeError("BrokerToken is not serializable")

    def __reduce_ex__(self, protocol: int) -> Any:
        raise TypeError("BrokerToken is not serializable")

    def __copy__(self) -> Any:
        raise TypeError("BrokerToken is not serializable")

    def __deepcopy__(self, memo: Any) -> Any:
        raise TypeError("BrokerToken is not serializable")


@dataclass(frozen=True)
class BrokerResult:
    status: Literal["SUCCEEDED", "DENIED", "UNRESOLVED"]
    reason_code: str
    credential_used: bool
    authorization_id: str | None = None
    token_hash: str | None = None
    payload: Any = None


class BrokerStore:
    """Durable Broker state: epoch, token state machine, parent usage, revocations."""

    def __init__(self, state_root: Path | str, *, clock: Callable[[], datetime] | None = None) -> None:
        self.state_root = Path(state_root)
        self.state_root.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.state_root / "broker.lock"
        self._lock_fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(self._lock_fd)
            raise BrokerAlreadyRunning("broker state root is already owned by another instance") from error
        self.db_path = self.state_root / "broker_state.sqlite3"
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.broker_epoch = uuid.uuid4().hex
        try:
            conn = self._connect()
            try:
                conn.execute("CREATE TABLE IF NOT EXISTS broker_meta (broker_epoch TEXT PRIMARY KEY)")
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS broker_tokens (
                        token_hash TEXT PRIMARY KEY,
                        authorization_id TEXT NOT NULL,
                        envelope_hash TEXT NOT NULL,
                        credential_ref TEXT NOT NULL,
                        credential_generation INTEGER NOT NULL,
                        audience TEXT NOT NULL,
                        broker_epoch TEXT NOT NULL,
                        status TEXT NOT NULL,
                        issued_at_utc TEXT NOT NULL,
                        expires_at_utc TEXT NOT NULL,
                        admitted_at_utc TEXT,
                        finished_at_utc TEXT,
                        credential_used INTEGER NOT NULL DEFAULT 0
                    )"""
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS broker_credential_usage ("
                    "credential_ref TEXT NOT NULL, generation INTEGER NOT NULL, used_count INTEGER NOT NULL, "
                    "updated_at_utc TEXT NOT NULL, PRIMARY KEY(credential_ref, generation))"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS broker_revocations ("
                    "token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, generation INTEGER NOT NULL, "
                    "revoked_at_utc TEXT NOT NULL, PRIMARY KEY(token_hash, credential_ref, generation))"
                )
                conn.execute("DELETE FROM broker_meta")
                conn.execute("INSERT INTO broker_meta(broker_epoch) VALUES (?)", (self.broker_epoch,))
            finally:
                conn.close()
        except Exception:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
            raise

    def _connect(self, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or not 1 <= busy_timeout_ms <= 5000:
            raise ValueError("busy_timeout_ms must be an integer from 1 to 5000")
        conn = sqlite3.connect(str(self.db_path), timeout=busy_timeout_ms / 1000.0, isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
        return conn

    def close(self) -> None:
        try:
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(self._lock_fd)

    def reserve_token(self, token_hash: str, authorization_id: str, envelope_hash: str, credential_ref: str,
                      credential_generation: int, audience: str, broker_epoch: str, issued_at_utc: str,
                      expires_at_utc: str, *, busy_timeout_ms: int = 5000) -> None:
        conn = self._connect(busy_timeout_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO broker_tokens(token_hash, authorization_id, envelope_hash, credential_ref, credential_generation, "
                "audience, broker_epoch, status, issued_at_utc, expires_at_utc, admitted_at_utc, finished_at_utc, credential_used) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'ISSUED', ?, ?, NULL, NULL, 0)",
                (token_hash, authorization_id, envelope_hash, credential_ref, credential_generation, audience,
                 broker_epoch, issued_at_utc, expires_at_utc),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def revoke_reserved_token(self, token_hash: str, *, busy_timeout_ms: int = 5000) -> None:
        conn = self._connect(busy_timeout_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status, credential_ref, credential_generation FROM broker_tokens WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
            if row is not None and row[0] == "ISSUED":
                now_text = _format_utc(self._clock())
                conn.execute("UPDATE broker_tokens SET status='REVOKED' WHERE token_hash=?", (token_hash,))
                conn.execute(
                    "INSERT OR IGNORE INTO broker_revocations(token_hash, credential_ref, generation, revoked_at_utc) "
                    "VALUES (?, ?, ?, ?)",
                    (token_hash, row[1], row[2], now_text),
                )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def get_token(self, token_hash: str, *, busy_timeout_ms: int = 5000) -> dict[str, Any] | None:
        conn = self._connect(busy_timeout_ms)
        try:
            row = conn.execute(
                "SELECT token_hash, authorization_id, envelope_hash, credential_ref, credential_generation, audience, "
                "broker_epoch, status, issued_at_utc, expires_at_utc, admitted_at_utc, finished_at_utc, credential_used "
                "FROM broker_tokens WHERE token_hash = ?", (token_hash,),
            ).fetchone()
            if row is None:
                return None
            return {
                "token_hash": row[0], "authorization_id": row[1], "envelope_hash": row[2],
                "credential_ref": row[3], "credential_generation": row[4], "audience": row[5],
                "broker_epoch": row[6], "status": row[7], "issued_at_utc": row[8],
                "expires_at_utc": row[9], "admitted_at_utc": row[10], "finished_at_utc": row[11],
                "credential_used": bool(row[12]),
            }
        finally:
            conn.close()

    @staticmethod
    def _is_revoked(conn: sqlite3.Connection, token_hash: str, credential_ref: str, generation: int) -> bool:
        row = conn.execute(
            "SELECT 1 FROM broker_revocations WHERE (token_hash=? AND credential_ref=? AND generation=?) "
            "OR (token_hash='*' AND credential_ref=? AND generation=?) LIMIT 1",
            (token_hash, credential_ref, generation, credential_ref, generation),
        ).fetchone()
        return row is not None

    def admit_token(self, token_hash: str, expected_epoch: str, now_utc: datetime, max_uses: int, *, busy_timeout_ms: int = 5000) -> str:
        conn = self._connect(busy_timeout_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT broker_epoch, status, credential_ref, credential_generation, expires_at_utc "
                "FROM broker_tokens WHERE token_hash = ?", (token_hash,),
            ).fetchone()
            if row is None:
                raise BrokerDenied("unknown_token")
            if row[0] != expected_epoch:
                raise BrokerDenied("broker_epoch_mismatch")
            if row[1] != "ISSUED":
                if row[1] == "ADMITTED":
                    raise BrokerDenied("already_admitted")
                raise BrokerDenied("token_unavailable")
            expires = _parse_utc(row[4])
            if expires is None or now_utc >= expires:
                conn.execute("UPDATE broker_tokens SET status='EXPIRED' WHERE token_hash=?", (token_hash,))
                conn.execute("COMMIT")
                raise BrokerDenied("token_expired")
            if self._is_revoked(conn, token_hash, row[2], row[3]):
                raise BrokerDenied("token_revoked")
            usage = conn.execute(
                "SELECT used_count FROM broker_credential_usage WHERE credential_ref=? AND generation=?",
                (row[2], row[3]),
            ).fetchone()
            used = 0 if usage is None else int(usage[0])
            if used >= max_uses:
                raise BrokerDenied("parent_budget_exhausted")
            now_text = _format_utc(now_utc)
            conn.execute(
                "INSERT INTO broker_credential_usage(credential_ref, generation, used_count, updated_at_utc) "
                "VALUES (?, ?, 1, ?) ON CONFLICT(credential_ref, generation) DO UPDATE SET "
                "used_count = used_count + 1, updated_at_utc = excluded.updated_at_utc",
                (row[2], row[3], now_text),
            )
            conn.execute(
                "UPDATE broker_tokens SET status='ADMITTED', admitted_at_utc=?, credential_used=0 "
                "WHERE token_hash=? AND status='ISSUED'",
                (now_text, token_hash),
            )
            conn.execute("COMMIT")
            return "ADMITTED"
        except BrokerDenied:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        except Exception as error:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise BrokerDenied("admission_failed") from error
        finally:
            conn.close()

    def expire_token(self, token_hash: str, *, busy_timeout_ms: int = 5000) -> None:
        conn = self._connect(busy_timeout_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE broker_tokens SET status='EXPIRED' WHERE token_hash=? AND status='ISSUED'",
                (token_hash,),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        finally:
            conn.close()

    def mark_token_finished(self, token_hash: str, credential_used: bool) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE broker_tokens SET status='FINISHED', finished_at_utc=?, credential_used=? "
                "WHERE token_hash=? AND status='ADMITTED'",
                (_format_utc(self._clock()), 1 if credential_used else 0, token_hash),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def revoke_token(self, token_hash: str, *, busy_timeout_ms: int = 5000) -> str:
        conn = self._connect(busy_timeout_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status, credential_ref, credential_generation FROM broker_tokens WHERE token_hash=?", (token_hash,)
            ).fetchone()
            if row is None:
                raise BrokerDenied("unknown_token")
            if row[0] == "ADMITTED":
                conn.execute("COMMIT")
                return "already_admitted"
            if row[0] == "REVOKED":
                conn.execute("COMMIT")
                return "REVOKED"
            if row[0] in {"EXPIRED", "FINISHED"}:
                conn.execute("COMMIT")
                return row[0]
            now_text = _format_utc(self._clock())
            conn.execute("UPDATE broker_tokens SET status='REVOKED' WHERE token_hash=?", (token_hash,))
            conn.execute(
                "INSERT OR IGNORE INTO broker_revocations(token_hash, credential_ref, generation, revoked_at_utc) VALUES (?, ?, ?, ?)",
                (token_hash, row[1], row[2], now_text),
            )
            conn.execute("COMMIT")
            return "REVOKED"
        except BrokerDenied:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        except Exception as error:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise BrokerDenied("revoke_failed") from error
        finally:
            conn.close()

    def revoke_credential(self, credential_ref: str, generation: int, *, busy_timeout_ms: int = 5000) -> int:
        conn = self._connect(busy_timeout_ms)
        try:
            conn.execute("BEGIN IMMEDIATE")
            now_text = _format_utc(self._clock())
            conn.execute(
                "INSERT OR IGNORE INTO broker_revocations(token_hash, credential_ref, generation, revoked_at_utc) VALUES ('*', ?, ?, ?)",
                (credential_ref, generation, now_text),
            )
            cursor = conn.execute(
                "UPDATE broker_tokens SET status='REVOKED' WHERE credential_ref=? AND credential_generation=? AND status='ISSUED'",
                (credential_ref, generation),
            )
            conn.execute("COMMIT")
            return int(cursor.rowcount)
        except Exception as error:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise BrokerDenied("revoke_failed") from error
        finally:
            conn.close()


def _sanitize_payload(value: Any, secrets_to_reject: tuple[str, ...], depth: int = 0) -> tuple[bool, Any]:
    if depth > _MAX_PAYLOAD_DEPTH:
        return False, "payload_too_deep"
    if isinstance(value, (SecretValue, CredentialAccess, BrokerToken)):
        return False, "secret_output_rejected"
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return True, value
    if isinstance(value, float):
        return (True, value) if math.isfinite(value) else (False, "payload_non_finite")
    if isinstance(value, str):
        if any(secret and secret in value for secret in secrets_to_reject):
            return False, "secret_output_rejected"
        return True, value
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            ok, item_value = _sanitize_payload(item, secrets_to_reject, depth + 1)
            if not ok:
                return False, item_value
            out.append(item_value)
        return True, out
    if isinstance(value, Mapping):
        out_dict: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                return False, "payload_non_string_key"
            if any(secret and secret in key for secret in secrets_to_reject):
                return False, "secret_output_rejected"
            ok, item_value = _sanitize_payload(item, secrets_to_reject, depth + 1)
            if not ok:
                return False, item_value
            out_dict[key] = item_value
        return True, out_dict
    return False, "payload_non_json"


class Broker:
    """Credential boundary over durable Gate authority and single-use scoped tokens."""

    def __init__(
        self,
        state_root: Path | str,
        gate_authority: GateAuthority,
        adapter_registry: AdapterRegistry,
        credential_provider: CredentialProvider,
        journal: Journal,
        *,
        max_token_ttl_seconds: int = _DEFAULT_TTL_SECONDS,
        clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
        secret_inventory: SecretInventory | None = None,
        secret_scanner: SecretOutputScanner | None = None,
    ) -> None:
        if isinstance(max_token_ttl_seconds, bool) or not isinstance(max_token_ttl_seconds, int) or not 1 <= max_token_ttl_seconds <= _MAX_TTL_SECONDS:
            raise BrokerError("max_token_ttl_seconds must be an integer from 1 to 300")
        if not isinstance(gate_authority, GateAuthority):
            raise BrokerError("gate_authority must be GateAuthority")
        if not isinstance(adapter_registry, AdapterRegistry):
            raise BrokerError("adapter_registry must be AdapterRegistry")
        self.gate_authority = gate_authority
        self.adapter_registry = adapter_registry
        self.credential_provider = credential_provider
        self.journal = journal
        self.max_token_ttl_seconds = max_token_ttl_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._monotonic = monotonic_clock or time.monotonic
        self._store = BrokerStore(state_root, clock=self._clock)
        self.broker_epoch = self._store.broker_epoch
        self._admission_lock = threading.RLock()
        self._minted: dict[str, tuple[datetime, float, float]] = {}
        self._token_observations: dict[str, tuple[datetime, float]] = {}
        self._observed_expired_tokens: set[str] = set()
        self._unavailable_credentials: set[str] = set()
        self._local_revoked_tokens: set[str] = set()
        self._local_revoked_credentials: set[tuple[str, int]] = set()
        self._local_revoked_refs: set[str] = set()
        self._cancellation_lock = threading.RLock()
        self._callback_entered_tokens: dict[str, tuple[str, int]] = {}
        if secret_inventory is not None and not isinstance(secret_inventory, SecretInventory):
            raise BrokerError("secret_inventory must be SecretInventory")
        self.secret_inventory = secret_inventory if secret_inventory is not None else SecretInventory()
        if secret_scanner is not None and (not isinstance(secret_scanner, SecretOutputScanner) or secret_scanner.inventory is not self.secret_inventory):
            raise BrokerError("secret_scanner must use this Broker's SecretInventory")
        self.secret_scanner = secret_scanner if secret_scanner is not None else SecretOutputScanner(self.secret_inventory)
        self._strict_execution = False
        self._execution_evidence_store: Any = None
        self._execution_validator: Callable[..., Any] | None = None
        self._execution_canonicalizer: Any = None
        self.execution_verifier: Callable[..., bool] | None = None
        self._boundary_cleanup_budget_seconds = 0.2
        self._boundary_db_timeout_ms = 80
        self._boundary_audit_timeout_seconds = 0.08

    def _boundary_deadline(self) -> float:
        return time.monotonic() + self._boundary_cleanup_budget_seconds

    def _remaining_seconds(self, deadline: float) -> float:
        return max(0.0, min(self._boundary_cleanup_budget_seconds, deadline - time.monotonic()))

    def _boundary_db_timeout(self, deadline: float) -> int:
        remaining = self._remaining_seconds(deadline)
        if remaining <= 0:
            return 0
        return max(1, min(self._boundary_db_timeout_ms, int(remaining * 1000)))

    def _boundary_audit_timeout(self, deadline: float) -> float:
        return max(0.0, min(self._boundary_audit_timeout_seconds, self._remaining_seconds(deadline)))

    def _acquire_admission_lock(self, deadline: float) -> bool:
        remaining = self._remaining_seconds(deadline)
        if remaining <= 0:
            return False
        return self._admission_lock.acquire(timeout=remaining)

    def configure_execution(
        self,
        *,
        evidence_store: Any,
        secret_scanner: SecretOutputScanner,
        canonicalizer: Any,
        validator: Callable[..., Any],
        verifier: Callable[..., bool],
    ) -> None:
        if self._strict_execution:
            raise BrokerError("execution plane already configured")
        if not isinstance(secret_scanner, SecretOutputScanner) or secret_scanner.inventory is not self.secret_inventory:
            raise BrokerError("execution scanner must use this Broker's SecretInventory")
        if not callable(validator) or not callable(verifier):
            raise BrokerError("execution validator and verifier must be callable")
        if not hasattr(evidence_store, "insert") or not hasattr(evidence_store, "get"):
            raise BrokerError("execution evidence store is invalid")
        if canonicalizer is None or not hasattr(canonicalizer, "schema_version"):
            raise BrokerError("execution canonicalizer is invalid")
        self._execution_evidence_store = evidence_store
        self.secret_scanner = secret_scanner
        self._execution_canonicalizer = canonicalizer
        self._execution_validator = validator
        self.execution_verifier = verifier
        self._strict_execution = True

    def close(self) -> None:
        self._store.close()
        self.secret_inventory.clear()

    def _now_utc(self) -> datetime:
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise BrokerDenied("clock_invalid")
        try:
            timestamp = now.timestamp()
        except Exception as error:
            raise BrokerDenied("clock_invalid") from error
        if not math.isfinite(timestamp):
            raise BrokerDenied("clock_invalid")
        return now.astimezone(timezone.utc)

    def _mono_now(self) -> float:
        value = self._monotonic()
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise BrokerDenied("monotonic_clock_invalid")
        return float(value)

    def _result(self, status: Literal["SUCCEEDED", "DENIED", "UNRESOLVED"], reason_code: str,
                credential_used: bool, authorization_id: str | None = None, token_hash: str | None = None,
                payload: Any = None) -> BrokerResult:
        return BrokerResult(
            status, _safe_reason_code(reason_code), bool(credential_used),
            _safe_authorization_id(authorization_id), _safe_token_hash(token_hash), payload,
        )

    def _audit(self, stage: str, verdict: str, *, authorization_id: str | None, token_hash: str | None,
               credential_ref: str | None, outcome: str, reason_code: str, credential_used: bool,
               envelope_hash: str | None, run_id: str | None, request_id: str | None,
               lock_timeout_seconds: float | None = None) -> Any:
        safe_auth = _safe_authorization_id(authorization_id) or "none"
        safe_token = _safe_token_hash(token_hash) or "none"
        safe_ref = _safe_credential_ref(credential_ref) or "none"
        safe_reason = _safe_reason_code(reason_code)
        reason = (
            f"BROKER stage={stage} authorization_id={safe_auth} token_hash={safe_token} "
            f"credential_ref={safe_ref} outcome={outcome} reason_code={safe_reason} "
            f"credential_used={'true' if credential_used else 'false'}"
        )
        digest_source = f"{stage}:{safe_auth}:{safe_token}:{safe_reason}".encode("utf-8")
        env_hash = envelope_hash if isinstance(envelope_hash, str) and _SHA256_RE.fullmatch(envelope_hash) else hashlib.sha256(digest_source).hexdigest()
        record = {
            "proposal_id": request_id or "broker-denial",
            "run_id": run_id or "broker",
            "verdict": verdict,
            "reason": reason,
            "envelope_hash": env_hash,
        }
        if lock_timeout_seconds is None:
            appended = self.journal.append(record, record_type="DECISION_RECORDED")
        else:
            try:
                appended = self.journal.append(
                    record, record_type="DECISION_RECORDED", lock_timeout_seconds=lock_timeout_seconds
                )
            except TypeError:
                appended = self.journal.append(record, record_type="DECISION_RECORDED")
        if lock_timeout_seconds is None:
            self.journal.flush()
        else:
            try:
                self.journal.flush(lock_timeout_seconds=lock_timeout_seconds)
            except TypeError:
                self.journal.flush()
        return appended

    def _deny(self, stage: str, reason_code: str, *, authorization_id: str | None = None,
              token_hash: str | None = None, credential_ref: str | None = None,
              envelope_hash: str | None = None, run_id: str | None = None,
              request_id: str | None = None, lock_timeout_seconds: float | None = None) -> BrokerResult:
        try:
            timeout = self._boundary_audit_timeout_seconds if lock_timeout_seconds is None else lock_timeout_seconds
            self._audit(stage, "DENY", authorization_id=authorization_id, token_hash=token_hash,
                        credential_ref=credential_ref, outcome="DENIED", reason_code=reason_code,
                        credential_used=False, envelope_hash=envelope_hash, run_id=run_id, request_id=request_id,
                        lock_timeout_seconds=timeout)
        except Exception:
            pass
        return self._result("DENIED", reason_code, False, authorization_id, token_hash)

    def _validate_grant(self, grant: Any, registration: AdapterRegistration, *, capability: str, resource: str,
                        destination: str | None, audience: str, now: datetime) -> str | None:
        if not isinstance(grant, CredentialGrant):
            return "invalid_credential_grant"
        if not _CREDENTIAL_REF_RE.fullmatch(grant.credential_ref) or not isinstance(grant.secret, SecretValue):
            return "invalid_credential_grant"
        if not grant.secret._reveal_for_broker():
            return "invalid_credential_grant"
        if not all(_valid_utf8_text(value) for value in (grant.capability, grant.resource, grant.audience)):
            return "invalid_credential_grant"
        if grant.destination is not None and not _valid_utf8_text(grant.destination):
            return "invalid_credential_grant"
        if isinstance(grant.max_uses, bool) or not isinstance(grant.max_uses, int) or grant.max_uses < 1:
            return "invalid_credential_grant"
        if isinstance(grant.generation, bool) or not isinstance(grant.generation, int) or grant.generation < 1:
            return "invalid_credential_grant"
        if not isinstance(grant.expires_at_utc, datetime) or grant.expires_at_utc.tzinfo is None:
            return "invalid_credential_grant"
        try:
            if grant.expires_at_utc.utcoffset() is None:
                return "invalid_credential_grant"
            if grant.expires_at_utc <= now:
                return "credential_expired"
        except Exception:
            return "invalid_credential_grant"
        if registration.credential_selection == "fixed_ref" and grant.credential_ref != registration.credential_ref:
            return "credential_binding_mismatch"
        if grant.capability != capability or grant.capability != registration.capability:
            return "scope_mismatch"
        if grant.resource != resource:
            return "scope_mismatch"
        if grant.audience != registration.adapter_id or grant.audience != audience:
            return "audience_mismatch"
        if registration.egress:
            if not destination or grant.destination != destination:
                return "destination_mismatch"
        else:
            if grant.destination is not None or destination is not None:
                return "destination_mismatch"
        return None

    def _validate_status(self, status: Any, grant: CredentialGrant, now: datetime) -> str | None:
        if not isinstance(status, CredentialStatus):
            return "invalid_credential_status"
        if not isinstance(status.live, bool) or not isinstance(status.revoked, bool):
            return "invalid_credential_status"
        if isinstance(status.generation, bool) or not isinstance(status.generation, int) or status.generation < 1:
            return "invalid_credential_status"
        if not isinstance(status.expires_at_utc, datetime) or status.expires_at_utc.tzinfo is None:
            return "invalid_credential_status"
        try:
            if status.expires_at_utc.utcoffset() is None:
                return "invalid_credential_status"
        except Exception:
            return "invalid_credential_status"
        if not status.live or status.revoked:
            return "credential_unavailable"
        if status.generation != grant.generation:
            return "credential_generation_mismatch"
        try:
            if status.expires_at_utc <= now or status.expires_at_utc != grant.expires_at_utc:
                return "credential_expired"
        except Exception:
            return "invalid_credential_status"
        return None

    def _binding_from(self, authorization: GateDispatchAuthorization, registration: AdapterRegistration,
                      grant: CredentialGrant) -> BrokerBinding:
        return BrokerBinding(
            authorization_id=authorization.authorization_id,
            authorization_hash=authorization.authorization_hash,
            envelope_hash=authorization.envelope_hash,
            dispatch_owner=authorization.dispatch_owner,
            run_id=authorization.run_id,
            request_id=authorization.request_id,
            principal=authorization.principal,
            policy_version=authorization.policy_version,
            capability=authorization.capability,
            resource=authorization.resource,
            destination=authorization.destination,
            audience=authorization.audience,
            verdict_hash=authorization.verdict_hash,
            approval_hash=authorization.approval_hash,
            authorization_deadline=authorization.authorization_deadline,
            state_version=authorization.state_version,
            issued_at_utc=authorization.issued_at_utc,
            credential_ref=grant.credential_ref,
            credential_generation=grant.generation,
        )

    def _envelope_matches(self, envelope: FrozenAuthorizedEnvelope, authorization: GateDispatchAuthorization,
                          registration: AdapterRegistration, grant: CredentialGrant) -> bool:
        return (
            envelope.authorization_id == authorization.authorization_id
            and envelope.authorization_hash == authorization.authorization_hash
            and envelope.envelope_hash == authorization.envelope_hash
            and envelope.run_id == authorization.run_id
            and envelope.request_id == authorization.request_id
            and envelope.principal == authorization.principal
            and envelope.policy_version == authorization.policy_version
            and envelope.capability == authorization.capability
            and envelope.resource == authorization.resource
            and envelope.destination == authorization.destination
            and envelope.approval_hash == authorization.approval_hash
            and envelope.audience == authorization.audience
            and envelope.state_version == authorization.state_version
            and envelope.capability == registration.capability
            and envelope.audience == registration.adapter_id
            and (registration.credential_selection == "scoped_exact" or registration.credential_ref == grant.credential_ref)
            and grant.capability == envelope.capability
            and grant.resource == envelope.resource
            and grant.destination == envelope.destination
            and grant.audience == envelope.audience
        )

    @staticmethod
    def _registration_ref_matches(registration: AdapterRegistration, ref: str) -> bool:
        return registration.credential_selection == "scoped_exact" or registration.credential_ref == ref

    def _profile_valid(self, envelope: FrozenAuthorizedEnvelope) -> bool:
        if not self._strict_execution:
            return True
        return (
            self._execution_canonicalizer is not None
            and envelope.schema_version == self._execution_canonicalizer.schema_version
            and envelope.canonicalization_profile == self._execution_canonicalizer.profile_id
        )

    def _observe_token_clock(self, token_hash: str, now: datetime, mono_now: float) -> str | None:
        if token_hash in self._observed_expired_tokens:
            return "token_expired"
        previous = self._token_observations.get(token_hash)
        if previous is not None and (now < previous[0] or mono_now < previous[1]):
            return "clock_or_lifetime_invalid"
        self._token_observations[token_hash] = (now, mono_now)
        return None

    def _mark_token_expired_observed(self, token_hash: str) -> None:
        self._observed_expired_tokens.add(token_hash)

    def _credential_revoked(self, credential_ref: str, generation: int) -> bool:
        with self._cancellation_lock:
            return credential_ref in self._local_revoked_refs or (credential_ref, generation) in self._local_revoked_credentials

    def _is_locally_revoked(self, token_hash: str, credential_ref: str, generation: int) -> bool:
        with self._cancellation_lock:
            return (
                token_hash in self._local_revoked_tokens
                or credential_ref in self._local_revoked_refs
                or (credential_ref, generation) in self._local_revoked_credentials
            )

    def _mark_local_token_revoked(self, token_hash: str) -> None:
        with self._cancellation_lock:
            self._local_revoked_tokens.add(token_hash)

    def _mark_local_credential_generation_revoked(self, credential_ref: str, generation: int) -> None:
        with self._cancellation_lock:
            self._local_revoked_credentials.add((credential_ref, generation))

    def _mark_local_credential_domain_revoked(self, credential_ref: str, generation: int) -> None:
        with self._cancellation_lock:
            self._local_revoked_credentials.add((credential_ref, generation))
            self._local_revoked_refs.add(credential_ref)

    def _callback_entered_for_credential(self, credential_ref: str, generation: int) -> bool:
        with self._cancellation_lock:
            return any(value == (credential_ref, generation) for value in self._callback_entered_tokens.values())

    def _enter_callback(self, token_hash: str, credential_ref: str, generation: int) -> bool:
        with self._cancellation_lock:
            if (token_hash in self._local_revoked_tokens
                    or credential_ref in self._local_revoked_refs
                    or (credential_ref, generation) in self._local_revoked_credentials):
                return False
            self._callback_entered_tokens[token_hash] = (credential_ref, generation)
            return True

    def _leave_callback(self, token_hash: str) -> None:
        with self._cancellation_lock:
            self._callback_entered_tokens.pop(token_hash, None)

    def _token_callback_entered(self, token_hash: str) -> bool:
        with self._cancellation_lock:
            return token_hash in self._callback_entered_tokens

    def _local_revoke_token_or_admitted(self, token_hash: str, auth_id: str | None) -> BrokerResult:
        with self._cancellation_lock:
            if token_hash in self._callback_entered_tokens:
                return self._result("UNRESOLVED", "already_admitted", True, auth_id, token_hash)
            self._mark_local_token_revoked(token_hash)
        return self._result("DENIED", "revoke_busy", False, auth_id, token_hash)

    def _local_revoke_credential_or_admitted(self, credential_ref: str, generation: int) -> BrokerResult:
        with self._cancellation_lock:
            already = any(value == (credential_ref, generation) for value in self._callback_entered_tokens.values())
            self._local_revoked_credentials.add((credential_ref, generation))
            self._local_revoked_refs.add(credential_ref)
        if already:
            return self._result("UNRESOLVED", "already_admitted", True)
        return self._result("DENIED", "revoke_busy", False)

    def _current_policy_version(self) -> str | None:
        try:
            value = self.gate_authority.current_policy_version()
        except Exception:
            return None
        return value if isinstance(value, str) and value else None

    def _gate_run_active(self, run_id: str) -> bool:
        try:
            return bool(self.gate_authority.is_run_active(run_id))
        except Exception:
            return False

    def _token_record(self, token: Any, *, busy_timeout_ms: int = 5000) -> tuple[str | None, dict[str, Any] | None]:
        if not isinstance(token, BrokerToken):
            return None, None
        try:
            raw = token._raw_for_broker()
        except Exception:
            return None, None
        if not isinstance(raw, str) or not raw:
            return None, None
        token_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if _safe_token_hash(getattr(token, "token_hash", None)) != token_hash:
            return None, None
        record = self._store.get_token(token_hash, busy_timeout_ms=busy_timeout_ms)
        if record is None:
            return token_hash, None
        if (
            getattr(token, "authorization_id", None) != record["authorization_id"]
            or getattr(token, "envelope_hash", None) != record["envelope_hash"]
            or getattr(token, "broker_epoch", None) != record["broker_epoch"]
            or getattr(token, "audience", None) != record["audience"]
            or getattr(token, "credential_ref", None) != record["credential_ref"]
            or getattr(token, "credential_generation", None) != record["credential_generation"]
        ):
            return token_hash, {"binding_mismatch": True}
        return token_hash, record

    def mint(self, authorization: GateDispatchAuthorization) -> BrokerToken | BrokerResult:
        boundary_deadline = self._boundary_deadline()
        if not self._acquire_admission_lock(boundary_deadline):
            return self._result("DENIED", "admission_busy", False)
        try:
            return self._mint_locked(authorization, boundary_deadline)
        finally:
            self._admission_lock.release()

    def _mint_locked(self, authorization: GateDispatchAuthorization, boundary_deadline: float | None = None) -> BrokerToken | BrokerResult:
        if boundary_deadline is None:
            boundary_deadline = self._boundary_deadline()
        db_timeout = self._boundary_db_timeout(boundary_deadline)
        if db_timeout == 0:
            return self._result("DENIED", "admission_busy", False)
        if not isinstance(authorization, GateDispatchAuthorization):
            return self._deny("MINT_DENIED", "invalid_authorization")
        auth_id = _safe_authorization_id(authorization.authorization_id)
        envelope_hash = authorization.envelope_hash if _SHA256_RE.fullmatch(authorization.envelope_hash or "") else None
        registration = self.adapter_registry.for_capability(authorization.capability)
        if registration is None:
            return self._deny("MINT_DENIED", "adapter_unregistered", authorization_id=auth_id,
                              envelope_hash=envelope_hash, run_id=authorization.run_id,
                              request_id=authorization.request_id)
        verification = self.gate_authority.verify_authorization(authorization, authorization)
        if not isinstance(verification, AuthorizationStatus) or not verification.valid:
            reason = verification.reason_code if isinstance(verification, AuthorizationStatus) else "authorization_verification_failed"
            return self._deny("MINT_DENIED", reason, authorization_id=auth_id,
                              credential_ref=registration.credential_ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if registration.credential_selection == "scoped_exact":
            selector = getattr(self.credential_provider, "select_for_scope", None)
            if not callable(selector):
                return self._deny("MINT_DENIED", "scope_selection_unavailable", authorization_id=auth_id,
                                  envelope_hash=envelope_hash, run_id=authorization.run_id,
                                  request_id=authorization.request_id)
            try:
                selected = selector(
                    authorization.capability, authorization.resource,
                    authorization.destination, authorization.audience,
                )
            except Exception:
                return self._deny("MINT_DENIED", "scope_selection_error", authorization_id=auth_id,
                                  envelope_hash=envelope_hash, run_id=authorization.run_id,
                                  request_id=authorization.request_id)
            if selected is None:
                return self._deny("MINT_DENIED", "scope_unavailable", authorization_id=auth_id,
                                  envelope_hash=envelope_hash, run_id=authorization.run_id,
                                  request_id=authorization.request_id)
            if isinstance(selected, (list, tuple)):
                for item in selected:
                    if isinstance(item, CredentialGrant):
                        self.secret_inventory.add_secret(item.secret)
                return self._deny("MINT_DENIED", "scope_selection_ambiguous", authorization_id=auth_id,
                                  envelope_hash=envelope_hash, run_id=authorization.run_id,
                                  request_id=authorization.request_id)
            if isinstance(selected, CredentialGrant):
                self.secret_inventory.add_secret(selected.secret)
            if not isinstance(selected, CredentialGrant) or not _CREDENTIAL_REF_RE.fullmatch(selected.credential_ref):
                return self._deny("MINT_DENIED", "invalid_credential_grant", authorization_id=auth_id,
                                  envelope_hash=envelope_hash, run_id=authorization.run_id,
                                  request_id=authorization.request_id)
            grant = selected
            ref = grant.credential_ref
        else:
            ref = registration.credential_ref
            if ref in self._unavailable_credentials:
                return self._deny("MINT_DENIED", "credential_provider_unavailable", authorization_id=auth_id,
                                  credential_ref=ref, envelope_hash=envelope_hash,
                                  run_id=authorization.run_id, request_id=authorization.request_id)
            try:
                grant = self.credential_provider.fetch(ref)
            except Exception:
                self._unavailable_credentials.add(ref)
                return self._deny("MINT_DENIED", "credential_provider_error", authorization_id=auth_id,
                                  credential_ref=ref, envelope_hash=envelope_hash,
                                  run_id=authorization.run_id, request_id=authorization.request_id)
            if isinstance(grant, CredentialGrant):
                self.secret_inventory.add_secret(grant.secret)
        try:
            now = self._now_utc()
        except BrokerDenied as error:
            return self._deny("MINT_DENIED", error.reason_code, authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        try:
            status = self.credential_provider.status(ref)
        except Exception:
            self._unavailable_credentials.add(ref)
            return self._deny("MINT_DENIED", "credential_provider_error", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        error = self._validate_grant(
            grant, registration, capability=authorization.capability, resource=authorization.resource,
            destination=authorization.destination, audience=authorization.audience, now=now,
        ) or self._validate_status(status, grant, now)
        if error:
            return self._deny("MINT_DENIED", error, authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if self._credential_revoked(grant.credential_ref, grant.generation):
            return self._deny("MINT_DENIED", "credential_revoked", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        try:
            now_after_provider = self._now_utc()
        except BrokerDenied as error:
            return self._deny("MINT_DENIED", error.reason_code, authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if now_after_provider < now:
            return self._deny("MINT_DENIED", "clock_or_lifetime_invalid", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        now = now_after_provider
        error = self._validate_grant(
            grant, registration, capability=authorization.capability, resource=authorization.resource,
            destination=authorization.destination, audience=authorization.audience, now=now,
        ) or self._validate_status(status, grant, now)
        if error:
            return self._deny("MINT_DENIED", error, authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        self.secret_inventory.add_secret(grant.secret)
        deadline: datetime | None = None
        if authorization.authorization_deadline is not None:
            deadline = _parse_utc(authorization.authorization_deadline)
            if deadline is None:
                return self._deny("MINT_DENIED", "invalid_authorization_deadline", authorization_id=auth_id,
                                  credential_ref=ref, envelope_hash=envelope_hash,
                                  run_id=authorization.run_id, request_id=authorization.request_id)
        token_expiry = min(now + timedelta(seconds=self.max_token_ttl_seconds), grant.expires_at_utc)
        if deadline is not None:
            token_expiry = min(token_expiry, deadline)
        if token_expiry <= now:
            return self._deny("MINT_DENIED", "authorization_expired", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        binding = self._binding_from(authorization, registration, grant)
        try:
            claim = self.gate_authority.claim_mint(authorization.authorization_id, binding, self.broker_epoch)
        except BrokerDenied as error:
            return self._deny("MINT_DENIED", error.reason_code, authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        except Exception:
            return self._deny("MINT_DENIED", "claim_mint_failed", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if (not isinstance(claim, MintClaim) or claim.envelope_hash != authorization.envelope_hash
                or compute_envelope_hash(claim.envelope) != authorization.envelope_hash):
            return self._deny("MINT_DENIED", "envelope_hash_mismatch", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if not self._envelope_matches(claim.envelope, authorization, registration, grant):
            return self._deny("MINT_DENIED", "envelope_binding_mismatch", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if not self._profile_valid(claim.envelope):
            return self._deny("MINT_DENIED", "canonicalization_profile_mismatch", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        try:
            mint_wall = self._now_utc()
            mint_mono = self._mono_now()
        except BrokerDenied as error:
            return self._deny("MINT_DENIED", error.reason_code, authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if mint_wall < now:
            return self._deny("MINT_DENIED", "clock_or_lifetime_invalid", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if mint_wall >= token_expiry:
            return self._deny("MINT_DENIED", "token_expired", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        lifetime_seconds = (token_expiry - mint_wall).total_seconds()
        if lifetime_seconds <= 0 or lifetime_seconds > self.max_token_ttl_seconds:
            return self._deny("MINT_DENIED", "clock_or_lifetime_invalid", authorization_id=auth_id,
                              credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        if self._remaining_seconds(boundary_deadline) <= 0:
            return self._result("DENIED", "admission_busy", False, authorization.authorization_id)
        db_timeout = self._boundary_db_timeout(boundary_deadline)
        if db_timeout == 0:
            return self._result("DENIED", "admission_busy", False, authorization.authorization_id)
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        self.secret_inventory.add_token(raw_token)
        try:
            self._store.reserve_token(
                token_hash, authorization.authorization_id, authorization.envelope_hash,
                grant.credential_ref, grant.generation, registration.adapter_id,
                self.broker_epoch, _format_utc(mint_wall), _format_utc(token_expiry),
                busy_timeout_ms=db_timeout,
            )
        except Exception:
            return self._deny("MINT_DENIED", "token_reservation_failed", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=envelope_hash,
                              run_id=authorization.run_id, request_id=authorization.request_id)
        try:
            self._audit("MINT", "ALLOW", authorization_id=authorization.authorization_id, token_hash=token_hash,
                        credential_ref=grant.credential_ref, outcome="MINTED", reason_code="minted",
                        credential_used=False, envelope_hash=authorization.envelope_hash,
                        run_id=authorization.run_id, request_id=authorization.request_id,
                        lock_timeout_seconds=self._boundary_audit_timeout(boundary_deadline))
        except Exception:
            self._mark_local_token_revoked(token_hash)
            try:
                self._store.revoke_reserved_token(token_hash, busy_timeout_ms=max(1, min(100, db_timeout)))
            except Exception:
                pass
            return self._result("DENIED", "audit_unavailable", False, authorization.authorization_id, token_hash)
        try:
            final_wall = self._now_utc()
            final_mono = self._mono_now()
        except BrokerDenied as error:
            self._mark_local_token_revoked(token_hash)
            try:
                self._store.revoke_reserved_token(token_hash, busy_timeout_ms=max(1, min(100, db_timeout)))
            except Exception:
                pass
            return self._result("DENIED", error.reason_code, False, authorization.authorization_id, token_hash)
        if final_wall >= token_expiry or final_wall < mint_wall or final_mono < mint_mono or final_mono - mint_mono >= lifetime_seconds:
            self._mark_local_token_revoked(token_hash)
            try:
                self._store.revoke_reserved_token(token_hash, busy_timeout_ms=max(1, min(100, db_timeout)))
            except Exception:
                pass
            return self._result("DENIED", "clock_or_lifetime_invalid" if final_wall < mint_wall or final_mono < mint_mono else "token_expired", False, authorization.authorization_id, token_hash)
        self._minted[token_hash] = (mint_wall, mint_mono, lifetime_seconds)
        self._token_observations[token_hash] = (final_wall, final_mono)
        return BrokerToken(
            raw_token, token_hash, authorization.authorization_id, authorization.envelope_hash,
            self.broker_epoch, token_expiry, registration.adapter_id, grant.credential_ref, grant.generation,
        )

    def validate(self, token: BrokerToken) -> BrokerResult:
        token_hash, record = self._token_record(token)
        if token_hash is None or record is None or record.get("binding_mismatch"):
            return self._result("DENIED", "invalid_token", False)
        if record["broker_epoch"] != self.broker_epoch or record["status"] != "ISSUED":
            return self._result("DENIED", "token_unavailable", False, record["authorization_id"], token_hash)
        if self._is_locally_revoked(token_hash, record["credential_ref"], record["credential_generation"]):
            return self._result("DENIED", "token_revoked", False, record["authorization_id"], token_hash)
        if record["credential_ref"] in self._unavailable_credentials:
            return self._result("DENIED", "credential_provider_unavailable", False, record["authorization_id"], token_hash)
        expires = _parse_utc(record["expires_at_utc"])
        if expires is None:
            return self._result("DENIED", "token_unavailable", False, record["authorization_id"], token_hash)
        minted = self._minted.get(token_hash)
        if minted is None:
            return self._result("DENIED", "mint_lifetime_unavailable", False, record["authorization_id"], token_hash)
        minted_wall, minted_mono, lifetime_seconds = minted
        try:
            now = self._now_utc()
            mono_now = self._mono_now()
        except BrokerDenied as error:
            return self._result("DENIED", error.reason_code, False, record["authorization_id"], token_hash)
        clock_error = self._observe_token_clock(token_hash, now, mono_now)
        if clock_error is not None:
            return self._result("DENIED", clock_error, False, record["authorization_id"], token_hash)
        if now < minted_wall or mono_now < minted_mono:
            return self._result("DENIED", "clock_or_lifetime_invalid", False, record["authorization_id"], token_hash)
        if now >= expires or mono_now - minted_mono >= lifetime_seconds:
            self._mark_token_expired_observed(token_hash)
            return self._result("DENIED", "token_expired", False, record["authorization_id"], token_hash)
        try:
            envelope = self.gate_authority.authorized_envelope(record["authorization_id"], self.broker_epoch)
        except BrokerDenied as error:
            return self._result("DENIED", error.reason_code, False, record["authorization_id"], token_hash)
        except Exception:
            return self._result("DENIED", "authorized_envelope_unavailable", False, record["authorization_id"], token_hash)
        registration = self.adapter_registry.for_audience(record["audience"])
        if (registration is None or compute_envelope_hash(envelope) != record["envelope_hash"]
                or envelope.audience != record["audience"]
                or envelope.capability != registration.capability
                or not self._registration_ref_matches(registration, record["credential_ref"])):
            return self._result("DENIED", "envelope_hash_mismatch", False, record["authorization_id"], token_hash)
        if not self._profile_valid(envelope):
            return self._result("DENIED", "canonicalization_profile_mismatch", False, record["authorization_id"], token_hash)
        policy_version = self._current_policy_version()
        if policy_version is None or policy_version != envelope.policy_version or not self._gate_run_active(envelope.run_id):
            return self._result("DENIED", "run_or_policy_inactive", False, record["authorization_id"], token_hash)
        try:
            status = self.credential_provider.status(record["credential_ref"])
        except Exception:
            self._unavailable_credentials.add(record["credential_ref"])
            return self._result("DENIED", "credential_provider_error", False, record["authorization_id"], token_hash)
        if (not isinstance(status, CredentialStatus) or not isinstance(status.live, bool) or not isinstance(status.revoked, bool)
                or isinstance(status.generation, bool) or not isinstance(status.generation, int)
                or not status.live or status.revoked
                or status.generation != record["credential_generation"]
                or not isinstance(status.expires_at_utc, datetime) or status.expires_at_utc.tzinfo is None):
            return self._result("DENIED", "credential_unavailable", False, record["authorization_id"], token_hash)
        try:
            if status.expires_at_utc.utcoffset() is None:
                return self._result("DENIED", "credential_unavailable", False, record["authorization_id"], token_hash)
        except Exception:
            return self._result("DENIED", "credential_unavailable", False, record["authorization_id"], token_hash)
        try:
            final_now = self._now_utc()
            final_mono = self._mono_now()
        except BrokerDenied as error:
            return self._result("DENIED", error.reason_code, False, record["authorization_id"], token_hash)
        clock_error = self._observe_token_clock(token_hash, final_now, final_mono)
        if clock_error is not None:
            return self._result("DENIED", clock_error, False, record["authorization_id"], token_hash)
        if final_now < minted_wall or final_mono < minted_mono or final_now < now or final_mono < mono_now:
            return self._result("DENIED", "clock_or_lifetime_invalid", False, record["authorization_id"], token_hash)
        if final_now >= expires or final_mono - minted_mono >= lifetime_seconds:
            self._mark_token_expired_observed(token_hash)
            return self._result("DENIED", "token_expired", False, record["authorization_id"], token_hash)
        try:
            if status.expires_at_utc <= final_now:
                return self._result("DENIED", "credential_unavailable", False, record["authorization_id"], token_hash)
        except Exception:
            return self._result("DENIED", "credential_unavailable", False, record["authorization_id"], token_hash)
        return self._result("SUCCEEDED", "ok", False, record["authorization_id"], token_hash)

    def with_credential(self, token: BrokerToken, callback: Callable[..., Any]) -> BrokerResult:
        if not isinstance(token, BrokerToken):
            return self._deny("ADMIT_DENIED", "invalid_token")
        boundary_deadline = self._boundary_deadline()
        if not self._acquire_admission_lock(boundary_deadline):
            return self._deny("ADMIT_DENIED", "admission_busy")
        try:
            admitted = self._admit_for_callback(token, callback, boundary_deadline)
        finally:
            self._admission_lock.release()
        if isinstance(admitted, BrokerResult):
            return admitted
        return self._execute_admitted_callback(admitted)

    def _admit_for_callback(self, token: BrokerToken, callback: Callable[..., Any], boundary_deadline: float | None = None) -> BrokerResult | dict[str, Any]:
        if boundary_deadline is None:
            boundary_deadline = self._boundary_deadline()
        db_timeout = self._boundary_db_timeout(boundary_deadline)
        if db_timeout == 0:
            return self._deny("ADMIT_DENIED", "admission_busy")
        try:
            token_hash, record = self._token_record(token, busy_timeout_ms=db_timeout)
        except Exception:
            return self._deny("ADMIT_DENIED", "admission_busy")
        if self._remaining_seconds(boundary_deadline) <= 0:
            return self._deny("ADMIT_DENIED", "admission_busy")
        if token_hash is None or record is None or record.get("binding_mismatch"):
            return self._deny("ADMIT_DENIED", "invalid_token")
        auth_id = record["authorization_id"]
        env_hash = record["envelope_hash"]
        if record["broker_epoch"] != self.broker_epoch:
            return self._deny("ADMIT_DENIED", "broker_epoch_mismatch", authorization_id=auth_id,
                              token_hash=token_hash, envelope_hash=env_hash)
        if record["status"] != "ISSUED":
            reason = "already_admitted" if record["status"] == "ADMITTED" else "token_unavailable"
            return self._deny("ADMIT_DENIED", reason, authorization_id=auth_id,
                              token_hash=token_hash, envelope_hash=env_hash)
        ref = record["credential_ref"]
        generation = record["credential_generation"]
        if self._is_locally_revoked(token_hash, ref, generation):
            return self._deny("ADMIT_DENIED", "token_revoked", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if ref in self._unavailable_credentials:
            return self._deny("ADMIT_DENIED", "credential_provider_unavailable", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        expires = _parse_utc(record["expires_at_utc"])
        if expires is None:
            return self._deny("ADMIT_DENIED", "token_unavailable", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        minted = self._minted.get(token_hash)
        if minted is None:
            return self._deny("ADMIT_DENIED", "mint_lifetime_unavailable", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        minted_wall, minted_mono, lifetime_seconds = minted
        try:
            pre_now = self._now_utc()
            pre_mono = self._mono_now()
        except BrokerDenied as error:
            return self._deny("ADMIT_DENIED", error.reason_code, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        clock_error = self._observe_token_clock(token_hash, pre_now, pre_mono)
        if clock_error is not None:
            return self._deny("ADMIT_DENIED", clock_error, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if pre_now < minted_wall or pre_mono < minted_mono:
            return self._deny("ADMIT_DENIED", "clock_or_lifetime_invalid", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if pre_mono - minted_mono >= lifetime_seconds or pre_now >= expires:
            self._mark_token_expired_observed(token_hash)
            self._store.expire_token(token_hash, busy_timeout_ms=db_timeout)
            return self._deny("ADMIT_DENIED", "token_expired", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        registration = self.adapter_registry.verify_callback(record["audience"], callback)
        if registration is None:
            return self._deny("ADMIT_DENIED", "unregistered_callback", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        try:
            envelope = self.gate_authority.authorized_envelope(auth_id, self.broker_epoch)
        except BrokerDenied as error:
            return self._deny("ADMIT_DENIED", error.reason_code, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        except Exception:
            return self._deny("ADMIT_DENIED", "authorized_envelope_unavailable", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if (not isinstance(envelope, FrozenAuthorizedEnvelope)
                or compute_envelope_hash(envelope) != env_hash
                or envelope.envelope_hash != env_hash
                or envelope.authorization_id != auth_id
                or envelope.audience != record["audience"]
                or envelope.capability != registration.capability
                or not self._registration_ref_matches(registration, ref)):
            return self._deny("ADMIT_DENIED", "envelope_hash_mismatch", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if not self._profile_valid(envelope):
            return self._deny("ADMIT_DENIED", "canonicalization_profile_mismatch", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        policy_version = self._current_policy_version()
        if policy_version is None or policy_version != envelope.policy_version or not self._gate_run_active(envelope.run_id):
            return self._deny("ADMIT_DENIED", "run_or_policy_inactive", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        try:
            grant = self.credential_provider.fetch(ref)
        except Exception:
            self._unavailable_credentials.add(ref)
            return self._deny("ADMIT_DENIED", "credential_provider_error", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if isinstance(grant, CredentialGrant):
            self.secret_inventory.add_secret(grant.secret)
        try:
            now = self._now_utc()
            mono_now = self._mono_now()
        except BrokerDenied as error:
            return self._deny("ADMIT_DENIED", error.reason_code, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        try:
            status = self.credential_provider.status(ref)
        except Exception:
            self._unavailable_credentials.add(ref)
            return self._deny("ADMIT_DENIED", "credential_provider_error", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if (not isinstance(grant, CredentialGrant) or grant.credential_ref != ref
                or grant.generation != generation):
            return self._deny("ADMIT_DENIED", "credential_binding_mismatch", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        error = self._validate_grant(
            grant, registration, capability=envelope.capability, resource=envelope.resource,
            destination=envelope.destination, audience=envelope.audience, now=now,
        ) or self._validate_status(status, grant, now)
        if error:
            return self._deny("ADMIT_DENIED", error, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        clock_error = self._observe_token_clock(token_hash, now, mono_now)
        if clock_error is not None:
            return self._deny("ADMIT_DENIED", clock_error, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if now < minted_wall or mono_now < minted_mono or now < pre_now or mono_now < pre_mono:
            return self._deny("ADMIT_DENIED", "clock_or_lifetime_invalid", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if mono_now - minted_mono >= lifetime_seconds or now >= expires:
            self._mark_token_expired_observed(token_hash)
            self._store.expire_token(token_hash, busy_timeout_ms=db_timeout)
            return self._deny("ADMIT_DENIED", "token_expired", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if self._is_locally_revoked(token_hash, ref, generation):
            return self._deny("ADMIT_DENIED", "token_revoked", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if self._remaining_seconds(boundary_deadline) <= 0:
            return self._deny("ADMIT_DENIED", "admission_busy", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        db_timeout = self._boundary_db_timeout(boundary_deadline)
        if db_timeout == 0:
            return self._deny("ADMIT_DENIED", "admission_busy", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        try:
            self._store.admit_token(token_hash, self.broker_epoch, now, grant.max_uses, busy_timeout_ms=db_timeout)
        except BrokerDenied as error:
            if error.reason_code == "token_expired":
                self._mark_token_expired_observed(token_hash)
            return self._deny("ADMIT_DENIED", error.reason_code, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        try:
            self._audit("ADMIT", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                        credential_ref=ref, outcome="ADMITTED", reason_code="admitted",
                        credential_used=False, envelope_hash=env_hash, run_id=envelope.run_id,
                        request_id=envelope.request_id,
                        lock_timeout_seconds=self._boundary_audit_timeout(boundary_deadline))
        except Exception:
            return self._result("DENIED", "audit_unavailable", False, auth_id, token_hash)
        try:
            final_status = self.credential_provider.status(ref)
        except Exception:
            self._unavailable_credentials.add(ref)
            return self._deny("ADMIT_DENIED", "final_authority_check_failed", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        final_policy = self._current_policy_version()
        final_run_active = self._gate_run_active(envelope.run_id)
        try:
            final_now = self._now_utc()
            final_mono = self._mono_now()
        except BrokerDenied as error:
            return self._deny("ADMIT_DENIED", error.reason_code, authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        clock_error = self._observe_token_clock(token_hash, final_now, final_mono)
        final_invalid = (
            clock_error is not None
            or final_now < minted_wall or final_mono < minted_mono
            or final_now < now or final_mono < mono_now
            or final_mono - minted_mono >= lifetime_seconds
            or final_now >= expires
            or not isinstance(final_status, CredentialStatus)
            or not isinstance(final_status.live, bool) or final_status.live is not True
            or not isinstance(final_status.revoked, bool) or final_status.revoked is not False
            or isinstance(final_status.generation, bool) or not isinstance(final_status.generation, int)
            or final_status.generation != grant.generation
            or not isinstance(final_status.expires_at_utc, datetime) or final_status.expires_at_utc.tzinfo is None
            or final_status.expires_at_utc != grant.expires_at_utc
            or final_status.expires_at_utc <= final_now
            or final_policy is None or final_policy != envelope.policy_version
            or not final_run_active
        )
        if final_invalid:
            if clock_error == "token_expired" or final_now >= expires or final_mono - minted_mono >= lifetime_seconds:
                self._mark_token_expired_observed(token_hash)
            return self._deny("ADMIT_DENIED", "final_authority_check_failed", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        if self._remaining_seconds(boundary_deadline) <= 0:
            return self._deny("ADMIT_DENIED", "admission_busy", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash,
                              lock_timeout_seconds=self._boundary_audit_timeout(boundary_deadline))
        if not self._enter_callback(token_hash, ref, generation):
            return self._deny("ADMIT_DENIED", "token_revoked", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash,
                              lock_timeout_seconds=self._boundary_audit_timeout(boundary_deadline))
        self.secret_inventory.add_secret(grant.secret)
        request = AuthorizedRequest(
            proposal_id=envelope.proposal_id, run_id=envelope.run_id, principal=envelope.principal,
            capability=envelope.capability, resource=envelope.resource, destination=envelope.destination,
            arguments_json=envelope.arguments_json, envelope_hash=envelope.envelope_hash,
            authorization_id=envelope.authorization_id, policy_version=envelope.policy_version,
            canonicalization_profile=envelope.canonicalization_profile or "",
            schema_version=envelope.schema_version,
        )
        access = CredentialAccess(grant.secret)
        return {
            "token_hash": token_hash, "auth_id": auth_id, "env_hash": env_hash, "ref": ref,
            "registration": registration, "envelope": envelope, "grant": grant,
            "request": request, "access": access,
            "raw_secret": grant.secret._reveal_for_broker(),
            "raw_token": token._raw_for_broker(),
        }

    def _execute_admitted_callback(self, ctx: dict[str, Any]) -> BrokerResult:
        token_hash = ctx["token_hash"]
        try:
            return self._execute_admitted_callback_inner(ctx)
        finally:
            self._leave_callback(token_hash)

    def _execute_admitted_callback_inner(self, ctx: dict[str, Any]) -> BrokerResult:
        token_hash = ctx["token_hash"]
        auth_id = ctx["auth_id"]
        env_hash = ctx["env_hash"]
        ref = ctx["ref"]
        envelope = ctx["envelope"]
        request = ctx["request"]
        access = ctx["access"]
        raw_secret = ctx["raw_secret"]
        raw_token = ctx["raw_token"]
        registration = self.adapter_registry.verify_callback(envelope.audience, ctx["registration"].callback)
        if registration is None:
            return self._deny("ADMIT_DENIED", "unregistered_callback", authorization_id=auth_id,
                              token_hash=token_hash, credential_ref=ref, envelope_hash=env_hash)
        callback = registration.callback
        try:
            callback_result = callback(request, access)
        except Exception as error:
            try:
                error_text = str(error)
            except Exception:
                error_text = ""
            leaked = self.secret_scanner.contains_text(error_text)
            finish_error = False
            try:
                self._store.mark_token_finished(token_hash, True)
            except Exception:
                finish_error = True
            if leaked:
                reason_code = "secret_output_rejected"
            elif finish_error:
                reason_code = "state_update_failed"
            else:
                reason_code = "adapter_exception"
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code=reason_code,
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", reason_code, True, auth_id, token_hash)
        if self._strict_execution:
            return self._finalize_strict_execution(ctx, callback_result)
        ok, sanitized = _sanitize_payload(callback_result, (raw_secret, raw_token))
        try:
            self._store.mark_token_finished(token_hash, True)
        except Exception:
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code="state_update_failed",
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", "state_update_failed", True, auth_id, token_hash)
        if not ok:
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code=str(sanitized),
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", str(sanitized), True, auth_id, token_hash)
        try:
            encoded_text = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            encoded = encoded_text.encode("utf-8")
        except Exception:
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code="payload_non_json",
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", "payload_non_json", True, auth_id, token_hash)
        if self.secret_scanner.contains_text(encoded_text):
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code="secret_output_rejected",
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", "secret_output_rejected", True, auth_id, token_hash)
        if len(encoded) > _MAX_PAYLOAD_BYTES:
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code="payload_too_large",
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", "payload_too_large", True, auth_id, token_hash)
        try:
            self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                        credential_ref=ref, outcome="SUCCEEDED", reason_code="ok",
                        credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                        request_id=envelope.request_id)
        except Exception:
            return self._result("UNRESOLVED", "journal_post_use_failed", True, auth_id, token_hash)
        return self._result("SUCCEEDED", "ok", True, auth_id, token_hash, sanitized)

    def _finalize_strict_execution(self, ctx: dict[str, Any], callback_result: Any) -> BrokerResult:
        token_hash = ctx["token_hash"]
        auth_id = ctx["auth_id"]
        env_hash = ctx["env_hash"]
        ref = ctx["ref"]
        envelope = ctx["envelope"]
        request = ctx["request"]
        if self._execution_validator is None or self._execution_evidence_store is None:
            return self._result("UNRESOLVED", "execution_unavailable", True, auth_id, token_hash)
        try:
            plan = self._execution_validator(request, envelope, callback_result)
        except Exception:
            plan = None
        if plan is None or not getattr(plan, "valid", False):
            reason = getattr(plan, "reason_code", "result_invalid")
            try:
                self._store.mark_token_finished(token_hash, True)
            except Exception:
                pass
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code=reason,
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", reason, True, auth_id, token_hash)
        wire = plan.wire_result
        if not getattr(plan, "success", False):
            try:
                self._store.mark_token_finished(token_hash, True)
            except Exception:
                return self._result("UNRESOLVED", "state_update_failed", True, auth_id, token_hash)
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code=plan.reason_code,
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", plan.reason_code, True, auth_id, token_hash, wire)
        if self.secret_scanner.contains_secret(wire):
            try:
                self._store.mark_token_finished(token_hash, True)
            except Exception:
                pass
            try:
                self._audit("USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                            credential_ref=ref, outcome="UNRESOLVED", reason_code="secret_output_rejected",
                            credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                            request_id=envelope.request_id)
            except Exception:
                pass
            return self._result("UNRESOLVED", "secret_output_rejected", True, auth_id, token_hash)
        seal_claim = {
            "effect_key": plan.effect_key,
            "scope_sha256": plan.scope_sha256,
            "capability": plan.capability,
            "provisional_evidence_id": plan.provisional_evidence_id,
            "payload_evidence_id": plan.payload_evidence_id,
            "result_sha256": plan.result_sha256,
            "result_bytes": plan.result_bytes,
            "payload_taint": plan.payload_taint,
            "status": "SUCCEEDED",
            "verified": True,
            "completion_ref": f"broker_use:{token_hash}",
        }
        if self.secret_scanner.contains_secret(seal_claim):
            return self._result("UNRESOLVED", "secret_output_rejected", True, auth_id, token_hash)
        try:
            self._store.mark_token_finished(token_hash, True)
        except Exception:
            return self._result("UNRESOLVED", "state_update_failed", True, auth_id, token_hash)
        try:
            audit_record = self._audit(
                "USE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                credential_ref=ref, outcome="SUCCEEDED", reason_code="ok",
                credential_used=True, envelope_hash=env_hash, run_id=envelope.run_id,
                request_id=envelope.request_id,
            )
        except Exception:
            return self._result("UNRESOLVED", "journal_post_use_failed", True, auth_id, token_hash)
        completion_ref = f"broker_use:{token_hash}:{audit_record.get('record_hash', 'flushed') if isinstance(audit_record, Mapping) else 'flushed'}"
        seal_claim["completion_ref"] = completion_ref
        if self.secret_scanner.contains_secret(seal_claim):
            return self._result("UNRESOLVED", "secret_output_rejected", True, auth_id, token_hash)
        occurred_at = self._now_utc().isoformat().replace("+00:00", "Z")
        from .evidence_store import Provenance
        try:
            self._execution_evidence_store.insert(
                f"execution_final:{plan.effect_key}", seal_claim,
                Provenance(actor="broker", mechanism="broker_finalize", occurred_at_utc=occurred_at),
                "trusted", "broker",
            )
        except Exception:
            return self._result("UNRESOLVED", "evidence_unavailable", True, auth_id, token_hash)
        return self._result("SUCCEEDED", "ok", True, auth_id, token_hash, wire)

    def revoke_token(self, token_or_id: BrokerToken | str) -> BrokerResult:
        if isinstance(token_or_id, BrokerToken):
            try:
                raw = token_or_id._raw_for_broker()
            except Exception:
                raw = None
            token_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest() if isinstance(raw, str) and raw else _safe_token_hash(getattr(token_or_id, "token_hash", None))
            auth_id = _safe_authorization_id(getattr(token_or_id, "authorization_id", None))
        elif isinstance(token_or_id, str):
            token_hash = token_or_id if _SHA256_RE.fullmatch(token_or_id) else hashlib.sha256(token_or_id.encode("utf-8")).hexdigest()
            auth_id = None
        else:
            return self._result("DENIED", "invalid_token", False)
        if token_hash is None:
            return self._result("DENIED", "invalid_token", False)
        deadline = self._boundary_deadline()
        if not self._acquire_admission_lock(deadline):
            return self._local_revoke_token_or_admitted(token_hash, auth_id)
        error_reason: str | None = None
        outcome: str | None = None
        already_admitted = False
        try:
            db_timeout = self._boundary_db_timeout(deadline)
            if db_timeout == 0:
                return self._local_revoke_token_or_admitted(token_hash, auth_id)
            already_admitted = self._token_callback_entered(token_hash)
            try:
                outcome = self._store.revoke_token(token_hash, busy_timeout_ms=db_timeout)
            except BrokerDenied as error:
                if error.reason_code == "revoke_failed":
                    self._mark_local_token_revoked(token_hash)
                error_reason = error.reason_code
            else:
                self._mark_local_token_revoked(token_hash)
        finally:
            self._admission_lock.release()
        if error_reason is not None:
            if already_admitted:
                try:
                    self._audit("REVOKE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                                credential_ref=None, outcome="UNRESOLVED", reason_code="already_admitted",
                                credential_used=True, envelope_hash=None, run_id=None, request_id=None,
                                lock_timeout_seconds=self._boundary_audit_timeout(deadline))
                except Exception:
                    pass
                return self._result("UNRESOLVED", "already_admitted", True, auth_id, token_hash)
            return self._deny("REVOKE_DENIED", error_reason, authorization_id=auth_id, token_hash=token_hash,
                              lock_timeout_seconds=self._boundary_audit_timeout(deadline))
        if outcome == "already_admitted":
            return self._result("UNRESOLVED", "already_admitted", True, auth_id, token_hash)
        if outcome == "EXPIRED":
            return self._deny("REVOKE_DENIED", "token_expired", authorization_id=auth_id, token_hash=token_hash,
                              lock_timeout_seconds=self._boundary_audit_timeout(deadline))
        if outcome == "FINISHED":
            return self._result("UNRESOLVED", "already_finished", True, auth_id, token_hash)
        try:
            self._audit("REVOKE", "ALLOW", authorization_id=auth_id, token_hash=token_hash,
                        credential_ref=None, outcome="REVOKED", reason_code="revoked",
                        credential_used=False, envelope_hash=None, run_id=None, request_id=None,
                        lock_timeout_seconds=self._boundary_audit_timeout(deadline))
        except Exception:
            return self._result("UNRESOLVED", "audit_unavailable", False, auth_id, token_hash)
        return self._result("SUCCEEDED", "revoked", False, auth_id, token_hash)

    def revoke_credential(self, credential_ref: str, generation: int) -> BrokerResult:
        if not isinstance(credential_ref, str) or not _CREDENTIAL_REF_RE.fullmatch(credential_ref):
            return self._deny("REVOKE_DENIED", "invalid_credential_ref")
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
            return self._deny("REVOKE_DENIED", "invalid_credential_generation")
        deadline = self._boundary_deadline()
        if not self._acquire_admission_lock(deadline):
            return self._local_revoke_credential_or_admitted(credential_ref, generation)
        error_reason: str | None = None
        count = 0
        already_admitted = False
        try:
            db_timeout = self._boundary_db_timeout(deadline)
            if db_timeout == 0:
                return self._local_revoke_credential_or_admitted(credential_ref, generation)
            already_admitted = self._callback_entered_for_credential(credential_ref, generation)
            try:
                count = self._store.revoke_credential(credential_ref, generation, busy_timeout_ms=db_timeout)
            except BrokerDenied as error:
                if error.reason_code == "revoke_failed":
                    self._mark_local_credential_domain_revoked(credential_ref, generation)
                error_reason = error.reason_code
            else:
                self._mark_local_credential_generation_revoked(credential_ref, generation)
        finally:
            self._admission_lock.release()
        if error_reason is not None:
            if already_admitted:
                try:
                    self._audit("REVOKE_CREDENTIAL", "ALLOW", authorization_id=None, token_hash=None,
                                credential_ref=credential_ref, outcome="UNRESOLVED", reason_code="already_admitted",
                                credential_used=True, envelope_hash=None, run_id=None, request_id=None,
                                lock_timeout_seconds=self._boundary_audit_timeout(deadline))
                except Exception:
                    pass
                return self._result("UNRESOLVED", "already_admitted", True)
            return self._deny("REVOKE_DENIED", error_reason, credential_ref=credential_ref,
                              lock_timeout_seconds=self._boundary_audit_timeout(deadline))
        try:
            if already_admitted:
                self._audit("REVOKE_CREDENTIAL", "ALLOW", authorization_id=None, token_hash=None,
                            credential_ref=credential_ref, outcome="UNRESOLVED", reason_code="already_admitted",
                            credential_used=True, envelope_hash=None, run_id=None, request_id=None,
                            lock_timeout_seconds=self._boundary_audit_timeout(deadline))
            else:
                self._audit("REVOKE_CREDENTIAL", "ALLOW", authorization_id=None, token_hash=None,
                            credential_ref=credential_ref, outcome="REVOKED", reason_code="credential_revoked",
                            credential_used=False, envelope_hash=None, run_id=None, request_id=None,
                            lock_timeout_seconds=self._boundary_audit_timeout(deadline))
        except Exception:
            return self._result("UNRESOLVED", "audit_unavailable", already_admitted)
        if already_admitted:
            return self._result("UNRESOLVED", "already_admitted", True)
        return self._result("SUCCEEDED", f"revoked_{count}", False)
