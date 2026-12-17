"""Append-only evidence store with provenance, taint, and support queries."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from .journal import Journal


_CLAIM_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_UTC_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_MAX_CLAIM_BYTES = 1_048_576
_TAINTS = {"trusted", "untrusted"}


class SupportStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    CONFLICTING = "CONFLICTING"


class EvidenceNotFound(Exception):
    pass


class EvidenceWriteDenied(Exception):
    pass


class ContentHashMismatch(Exception):
    pass


@dataclass(frozen=True)
class Provenance:
    actor: str
    mechanism: str
    occurred_at_utc: str


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    claim_key: str
    claim: dict[str, Any]
    source: Provenance
    recorded_at_utc: str
    taint: Literal["trusted", "untrusted"]
    content_hash: str
    derived_from: tuple[str, ...]
    last_journal_record_hash: str
    writer_principal: str = "legacy"


class EvidenceStore:
    def __init__(
        self,
        db_path: Path | str,
        journal: Journal,
        *,
        authorize_write: Callable[[str, str], bool] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.journal = journal
        self.authorize_write = authorize_write or (
            lambda principal, claim_key: principal == "broker"
            if claim_key.startswith("execution_final:")
            else principal in {"executor", "intake"}
        )
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_records (
              evidence_id TEXT PRIMARY KEY,
              claim_key TEXT NOT NULL,
              claim_json TEXT NOT NULL,
              content_hash TEXT NOT NULL,
              source_json TEXT NOT NULL,
              recorded_at_utc TEXT NOT NULL,
              taint TEXT NOT NULL CHECK(taint IN ('trusted','untrusted')),
              derived_from_json TEXT NOT NULL,
              last_journal_record_hash TEXT NOT NULL
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_claim_key ON evidence_records(claim_key)")
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence_records "
            "BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END"
        )
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence_records "
            "BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END"
        )
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS evidence_no_replace BEFORE INSERT ON evidence_records "
            "WHEN EXISTS (SELECT 1 FROM evidence_records WHERE evidence_id = NEW.evidence_id) "
            "BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_writer_principals (
              evidence_id TEXT PRIMARY KEY,
              writer_principal TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS evidence_writer_no_update BEFORE UPDATE ON evidence_writer_principals "
            "BEGIN SELECT RAISE(ABORT, 'evidence writer principals are immutable'); END"
        )
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS evidence_writer_no_delete BEFORE DELETE ON evidence_writer_principals "
            "BEGIN SELECT RAISE(ABORT, 'evidence writer principals are immutable'); END"
        )

    def insert(
        self,
        claim_key: str,
        claim: dict[str, Any],
        source: Provenance,
        taint: Literal["trusted", "untrusted"],
        principal: str,
        *,
        expected_content_hash: str | None = None,
    ) -> EvidenceRecord:
        with self._lock:
            self._validate_write(claim_key, source, taint, principal)
            claim_json, content_hash = self._canonical_claim(claim)
            self._check_expected_hash(content_hash, expected_content_hash)
            return self._insert_record(claim_key, claim_json, content_hash, source, taint, principal, ())

    def derive(
        self,
        claim_key: str,
        claim: dict[str, Any],
        derived_from_ids: tuple[str, ...] | list[str],
        source: Provenance,
        principal: str,
        *,
        expected_content_hash: str | None = None,
    ) -> EvidenceRecord:
        with self._lock:
            self._validate_write(claim_key, source, "trusted", principal)
            if not derived_from_ids:
                raise ValueError("derived evidence requires at least one parent evidence id")
            claim_json, content_hash = self._canonical_claim(claim)
            self._check_expected_hash(content_hash, expected_content_hash)
            parents = [self.get(parent_id) for parent_id in derived_from_ids]
            taint: Literal["trusted", "untrusted"] = (
                "untrusted" if any(parent.taint == "untrusted" for parent in parents) else "trusted"
            )
            return self._insert_record(
                claim_key,
                claim_json,
                content_hash,
                source,
                taint,
                principal,
                tuple(parent.evidence_id for parent in parents),
            )

    def get(self, evidence_id: str) -> EvidenceRecord:
        if not isinstance(evidence_id, str) or not evidence_id:
            raise ValueError("evidence_id must be a non-empty string")
        with self._lock:
            row = self._conn.execute(
                "SELECT e.evidence_id, e.claim_key, e.claim_json, e.content_hash, e.source_json, e.recorded_at_utc, "
                "e.taint, e.derived_from_json, e.last_journal_record_hash, "
                "COALESCE((SELECT w.writer_principal FROM evidence_writer_principals w WHERE w.evidence_id = e.evidence_id), 'legacy') "
                "FROM evidence_records e WHERE e.evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                raise EvidenceNotFound(evidence_id)
            return self._row_to_record(row)

    def list_for_claim(self, claim_key: str) -> list[EvidenceRecord]:
        self._validate_claim_key(claim_key)
        with self._lock:
            rows = self._conn.execute(
                "SELECT e.evidence_id, e.claim_key, e.claim_json, e.content_hash, e.source_json, e.recorded_at_utc, "
                "e.taint, e.derived_from_json, e.last_journal_record_hash, "
                "COALESCE((SELECT w.writer_principal FROM evidence_writer_principals w WHERE w.evidence_id = e.evidence_id), 'legacy') "
                "FROM evidence_records e WHERE e.claim_key = ? ORDER BY e.rowid ASC",
                (claim_key,),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]

    def query(self, claim_key: str, *, require_trusted: bool = False) -> SupportStatus:
        records = self.list_for_claim(claim_key)
        if require_trusted:
            records = [record for record in records if record.taint == "trusted"]
        if not records:
            return SupportStatus.UNSUPPORTED
        if len({record.content_hash for record in records}) > 1:
            return SupportStatus.CONFLICTING
        return SupportStatus.SUPPORTED

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _insert_record(
        self,
        claim_key: str,
        claim_json: str,
        content_hash: str,
        source: Provenance,
        taint: Literal["trusted", "untrusted"],
        principal: str,
        derived_from: tuple[str, ...],
    ) -> EvidenceRecord:
        evidence_id = str(uuid.uuid4())
        source_json = json.dumps(self._source_dict(source), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        derived_json = json.dumps(list(derived_from), separators=(",", ":"))
        recorded_at = self._timestamp()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            journal_record = self._journal_insert(evidence_id, claim_key, taint, content_hash, principal)
            self._conn.execute(
                "INSERT INTO evidence_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (evidence_id, claim_key, claim_json, content_hash, source_json, recorded_at, taint, derived_json, journal_record["record_hash"]),
            )
            self._conn.execute(
                "INSERT INTO evidence_writer_principals(evidence_id, writer_principal) VALUES (?, ?)",
                (evidence_id, principal),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return EvidenceRecord(
            evidence_id,
            claim_key,
            json.loads(claim_json),
            source,
            recorded_at,
            taint,
            content_hash,
            derived_from,
            journal_record["record_hash"],
            principal,
        )

    def _journal_insert(self, evidence_id: str, claim_key: str, taint: str, content_hash: str, principal: str) -> dict[str, Any]:
        record = self.journal.append(
            {
                "proposal_id": evidence_id,
                "run_id": principal,
                "verdict": "ALLOW",
                "reason": f"evidence_insert claim_key={claim_key} taint={taint} content_hash={content_hash}",
                "envelope_hash": content_hash,
            },
            record_type="EVIDENCE_INSERT",
        )
        self._flush_journal_if_batch()
        return record

    def _flush_journal_if_batch(self) -> None:
        if getattr(self.journal, "fsync_policy", "always") == "batch":
            flush = getattr(self.journal, "flush", None)
            if flush is not None:
                flush()

    def _validate_write(self, claim_key: str, source: Provenance, taint: str, principal: str) -> None:
        self._validate_claim_key(claim_key)
        self._validate_source(source)
        if taint not in _TAINTS:
            raise ValueError("taint must be trusted or untrusted")
        if not isinstance(principal, str) or not principal:
            raise ValueError("principal must be a non-empty string")
        required_principal = self._reserved_namespace_principal(claim_key)
        if required_principal is None:
            raise EvidenceWriteDenied(f"reserved execution namespace is not writable: {claim_key}")
        if required_principal != "unrestricted" and principal != required_principal:
            raise EvidenceWriteDenied(f"{principal} may not insert evidence for {claim_key}")
        if not self.authorize_write(principal, claim_key):
            raise EvidenceWriteDenied(f"{principal} may not insert evidence for {claim_key}")

    @staticmethod
    def _reserved_namespace_principal(claim_key: str) -> str | None:
        if claim_key.startswith(("execution_payload:", "execution_provisional:")):
            effect_key = claim_key.split(":", 1)[1]
            if re.fullmatch(r"[0-9a-f]{64}", effect_key) is None:
                raise ValueError("invalid execution claim key")
            return "executor"
        if claim_key.startswith("execution_final:"):
            effect_key = claim_key.split(":", 1)[1]
            if re.fullmatch(r"[0-9a-f]{64}", effect_key) is None:
                raise ValueError("invalid execution claim key")
            return "broker"
        if claim_key.startswith("execution_"):
            return None
        return "unrestricted"

    @staticmethod
    def _validate_claim_key(claim_key: str) -> None:
        if not isinstance(claim_key, str) or _CLAIM_KEY_RE.fullmatch(claim_key) is None:
            raise ValueError("invalid claim_key")

    @staticmethod
    def _validate_source(source: Provenance) -> None:
        if not isinstance(source, Provenance):
            raise ValueError("source must be a Provenance record")
        for field in ("actor", "mechanism", "occurred_at_utc"):
            value = getattr(source, field)
            if not isinstance(value, str) or not value:
                raise ValueError(f"source.{field} must be a non-empty string")
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as error:
                raise ValueError(f"source.{field} must be valid UTF-8") from error
        EvidenceStore._validate_occurred_at(source.occurred_at_utc)

    @staticmethod
    def _validate_occurred_at(value: str) -> None:
        if not _UTC_TIMESTAMP_RE.fullmatch(value):
            raise ValueError("source.occurred_at_utc must be an ISO-8601 UTC timestamp ending in Z")
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError("source.occurred_at_utc must be a valid ISO-8601 UTC timestamp") from error

    @staticmethod
    def _source_dict(source: Provenance) -> dict[str, str]:
        return {"actor": source.actor, "mechanism": source.mechanism, "occurred_at_utc": source.occurred_at_utc}

    @staticmethod
    def _row_to_record(row: tuple[Any, ...]) -> EvidenceRecord:
        source_data = json.loads(row[4])
        return EvidenceRecord(
            row[0], row[1], json.loads(row[2]), Provenance(**source_data), row[5], row[6], row[3],
            tuple(json.loads(row[7])), row[8], row[9] if len(row) > 9 else "legacy",
        )

    @staticmethod
    def _canonical_claim(claim: dict[str, Any]) -> tuple[str, str]:
        if not isinstance(claim, dict):
            raise ValueError("claim must be an object")
        EvidenceStore._validate_json_native(claim)
        try:
            text = json.dumps(claim, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            payload = (text + "\n").encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError) as error:
            raise ValueError("claim must be UTF-8 JSON-serializable") from error
        if len(payload) > _MAX_CLAIM_BYTES:
            raise ValueError("claim exceeds maximum size")
        return text, hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _check_expected_hash(actual: str, expected: str | None) -> None:
        if expected is None:
            return
        if not isinstance(expected, str) or re.fullmatch(r"[a-f0-9]{64}", expected) is None:
            raise ValueError("expected_content_hash must be lowercase SHA-256")
        if expected != actual:
            raise ContentHashMismatch("content hash does not match claim")

    @staticmethod
    def _validate_json_native(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("claim object keys must be strings")
                EvidenceStore._validate_json_native(item)
        elif isinstance(value, list):
            for item in value:
                EvidenceStore._validate_json_native(item)
        elif value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError("claim must contain only JSON-native values")

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
