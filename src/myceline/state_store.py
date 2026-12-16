"""Durable versioned state store with compare-and-swap semantics."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .journal import Journal


_OBJECT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_MAX_STATE_BYTES = 1_048_576


class StateConflict(Exception):
    def __init__(self, current_version: int) -> None:
        super().__init__(f"state conflict at version {current_version}")
        self.current_version = current_version


class StateNotFound(Exception):
    pass


class StateAlreadyExists(Exception):
    pass


class StateWriteDenied(Exception):
    pass


@dataclass(frozen=True)
class StateRecord:
    object_id: str
    version: int
    state: dict[str, Any]
    state_hash: str
    updated_at_utc: str
    last_journal_record_hash: str


class StateStore:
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
        self.authorize_write = authorize_write or (lambda principal, _object_id: principal == "orchestrator")
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS state_objects (
              object_id TEXT PRIMARY KEY,
              version INTEGER NOT NULL CHECK(version >= 1),
              state_json TEXT NOT NULL,
              state_hash TEXT NOT NULL,
              updated_at_utc TEXT NOT NULL,
              last_journal_record_hash TEXT NOT NULL
            )
            """
        )

    def create(self, object_id: str, initial_state: dict[str, Any], principal: str) -> StateRecord:
        self._validate_identity(object_id, principal)
        state_json, state_hash = self._canonical_state(initial_state)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                "SELECT version FROM state_objects WHERE object_id = ?", (object_id,)
            ).fetchone()
            if existing is not None:
                raise StateAlreadyExists(object_id)
            journal_record = self._journal_mutation(object_id, principal, 0, 1, state_hash)
            timestamp = self._timestamp()
            self._conn.execute(
                "INSERT INTO state_objects VALUES (?, ?, ?, ?, ?, ?)",
                (object_id, 1, state_json, state_hash, timestamp, journal_record["record_hash"]),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return StateRecord(object_id, 1, json.loads(state_json), state_hash, timestamp, journal_record["record_hash"])

    def get(self, object_id: str) -> StateRecord:
        self._validate_object_id(object_id)
        row = self._conn.execute(
            "SELECT object_id, version, state_json, state_hash, updated_at_utc, last_journal_record_hash "
            "FROM state_objects WHERE object_id = ?",
            (object_id,),
        ).fetchone()
        if row is None:
            raise StateNotFound(object_id)
        return StateRecord(
            object_id=row[0],
            version=row[1],
            state=json.loads(row[2]),
            state_hash=row[3],
            updated_at_utc=row[4],
            last_journal_record_hash=row[5],
        )

    def compare_and_swap(
        self,
        object_id: str,
        expected_version: int,
        new_state: dict[str, Any],
        principal: str,
    ) -> StateRecord:
        self._validate_identity(object_id, principal)
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        state_json, state_hash = self._canonical_state(new_state)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            current = self.get(object_id)
            if current.version != expected_version:
                raise StateConflict(current.version)
            new_version = current.version + 1
            journal_record = self._journal_mutation(object_id, principal, current.version, new_version, state_hash)
            timestamp = self._timestamp()
            cursor = self._conn.execute(
                "UPDATE state_objects SET version=?, state_json=?, state_hash=?, updated_at_utc=?, "
                "last_journal_record_hash=? WHERE object_id=? AND version=?",
                (new_version, state_json, state_hash, timestamp, journal_record["record_hash"], object_id, expected_version),
            )
            if cursor.rowcount != 1:
                raise StateConflict(current.version)
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return StateRecord(object_id, new_version, json.loads(state_json), state_hash, timestamp, journal_record["record_hash"])

    def close(self) -> None:
        self._conn.close()

    def _flush_journal_if_batch(self) -> None:
        if getattr(self.journal, "fsync_policy", "always") == "batch":
            flush = getattr(self.journal, "flush", None)
            if flush is not None:
                flush()

    def _journal_mutation(
        self,
        object_id: str,
        principal: str,
        prev_version: int,
        new_version: int,
        state_hash: str,
    ) -> dict[str, Any]:
        record = self.journal.append(
            {
                "proposal_id": object_id,
                "run_id": principal,
                "verdict": "ALLOW",
                "reason": f"state_mutation prev_version={prev_version} new_version={new_version} object_id={object_id}",
                "envelope_hash": state_hash,
            },
            record_type="STATE_MUTATION",
        )
        self._flush_journal_if_batch()
        return record

    def _validate_identity(self, object_id: str, principal: str) -> None:
        self._validate_object_id(object_id)
        if not isinstance(principal, str) or not principal:
            raise ValueError("principal must be a non-empty string")
        if not self.authorize_write(principal, object_id):
            raise StateWriteDenied(f"{principal} may not write {object_id}")

    @staticmethod
    def _validate_object_id(object_id: str) -> None:
        if not isinstance(object_id, str) or _OBJECT_ID_RE.fullmatch(object_id) is None:
            raise ValueError("invalid object_id")

    @staticmethod
    def _canonical_state(state: dict[str, Any]) -> tuple[str, str]:
        if not isinstance(state, dict):
            raise ValueError("state must be an object")
        StateStore._validate_json_native(state)
        try:
            text = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            payload = (text + "\n").encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError) as error:
            raise ValueError("state must be UTF-8 JSON-serializable") from error
        if len(payload) > _MAX_STATE_BYTES:
            raise ValueError("state exceeds maximum size")
        return text, hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _validate_json_native(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("state object keys must be strings")
                StateStore._validate_json_native(item)
        elif isinstance(value, list):
            for item in value:
                StateStore._validate_json_native(item)
        elif value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError("state must contain only JSON-native values")

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
