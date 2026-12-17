"""Segmented, append-only, hash-chained JSONL journal."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import posixpath
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from .types import JournalValidation


@dataclass(frozen=True)
class _JournalPosition:
    segment_id: int
    path: Path
    prev_segment_last_hash: str
    last_hash: str
    last_sequence: int
    size: int
    writable: bool
    needs_header: bool


_RECORD_FIELDS = {
    "record_id",
    "timestamp_utc",
    "record_type",
    "sequence",
    "segment_id",
    "prev_segment_last_hash",
    "proposal_id",
    "run_id",
    "verdict",
    "reason",
    "envelope_hash",
    "prev_hash",
    "record_hash",
}
_CALLER_FIELDS = {
    "proposal_id",
    "run_id",
    "verdict",
    "reason",
    "envelope_hash",
}
_CONTROL_FIELDS = _RECORD_FIELDS - _CALLER_FIELDS
_SEGMENT_PATTERN = re.compile(r"^journal-(\d{6,})\.jsonl$")
_TIMESTAMP_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$")


class JournalCorrupt(RuntimeError):
    """Raised when existing journal history cannot be trusted."""


class JournalBusy(RuntimeError):
    """Raised when a bounded journal lock attempt cannot acquire the journal."""


class Journal:
    """Append-only journal split into hash-chained segment files."""

    def __init__(
        self,
        segment_dir: Path | str,
        *,
        max_segment_bytes: int = 1_048_576,
        fsync_policy: Literal["always", "batch"] = "always",
    ) -> None:
        if isinstance(max_segment_bytes, bool) or not isinstance(max_segment_bytes, int):
            raise ValueError("max_segment_bytes must be an integer")
        if max_segment_bytes <= 0:
            raise ValueError("max_segment_bytes must be positive")
        if fsync_policy not in {"always", "batch"}:
            raise ValueError("fsync_policy must be 'always' or 'batch'")

        self.segment_dir = Path(segment_dir)
        self.segment_dir.mkdir(parents=True, exist_ok=True)
        self.max_segment_bytes = max_segment_bytes
        self.fsync_policy = fsync_policy
        self.lock_path = self.segment_dir / "journal.lock"

    def append(
        self,
        record: dict[str, Any],
        *,
        record_type: str = "DECISION_RECORDED",
        lock_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if record_type not in {"DECISION_RECORDED", "STATE_MUTATION", "EVIDENCE_INSERT"}:
            raise ValueError("public append may only create DECISION_RECORDED, STATE_MUTATION, or EVIDENCE_INSERT records")
        clean_record = self._validate_caller_record(record, record_type)

        with self.lock_path.open("a+") as lock_handle:
            self._acquire_exclusive(lock_handle, lock_timeout_seconds)
            validation = self.validate_detailed()
            if not validation.valid:
                self._seal_segments()
                raise JournalCorrupt(
                    f"journal history is invalid at line {validation.first_bad_index}: "
                    f"{validation.reason}"
                )

            position = self._active_position(validation.last_hash or "genesis")
            target, records = self._records_for_append(clean_record, position, record_type)
            for entry in records:
                self._write_line(target, entry)
            if self.fsync_policy == "always":
                self._fsync_path(target)
                self._fsync_dir(self.segment_dir)
        return records[-1]

    def records(self) -> list[dict[str, Any]]:
        validation = self.validate_detailed()
        if not validation.valid:
            raise JournalCorrupt(
                f"journal history is invalid at line {validation.first_bad_index}: "
                f"{validation.reason}"
            )
        return [json.loads(line) for _, _, _, line in self._iter_lines()]

    def validate(self) -> bool:
        return self.validate_detailed().valid

    def validate_detailed(self) -> JournalValidation:
        expected_sequence = 1
        expected_prev_hash = "genesis"
        last_hash: str | None = None
        active_segment_id: int | None = None
        segment_prev_last_hash: str | None = None
        expected_segment_id = 1

        for global_index, segment_id, segment_line, line in self._iter_lines(1):
            record, reason = self._validated_record(
                line,
                expected_sequence,
                expected_prev_hash,
                segment_id,
            )
            if reason is not None or record is None:
                return JournalValidation(False, global_index, reason, last_hash)

            if segment_id != active_segment_id:
                if segment_id != expected_segment_id:
                    return JournalValidation(False, global_index, "segment IDs are not contiguous from 1", last_hash)
                expected_segment_id += 1
            reason, active_segment_id, segment_prev_last_hash = self._segment_state_reason(
                record,
                segment_id,
                segment_line,
                active_segment_id,
                segment_prev_last_hash,
                expected_prev_hash,
            )
            if reason is not None:
                return JournalValidation(False, global_index, reason, last_hash)
            if record["prev_hash"] != expected_prev_hash:
                return JournalValidation(False, global_index, "previous-record hash does not match", last_hash)

            expected_sequence += 1
            expected_prev_hash = record["record_hash"]
            last_hash = record["record_hash"]

        return JournalValidation(True, None, None, last_hash)

    def _segment_state_reason(
        self,
        record: dict[str, Any],
        segment_id: int,
        segment_line: int,
        active_segment_id: int | None,
        segment_prev_last_hash: str | None,
        expected_prev_hash: str,
    ) -> tuple[str | None, int | None, str | None]:
        if segment_id != active_segment_id:
            if segment_line != 1 or record["record_type"] != "SEGMENT_HEADER":
                return "segment does not begin with a SEGMENT_HEADER", active_segment_id, segment_prev_last_hash
            expected_prev_segment = "genesis" if segment_id == 1 else expected_prev_hash
            if record["prev_segment_last_hash"] != expected_prev_segment:
                return "segment header does not carry prior segment final hash", active_segment_id, segment_prev_last_hash
            return None, segment_id, record["prev_segment_last_hash"]
        if segment_line == 1 or record["record_type"] not in {"DECISION_RECORDED", "STATE_MUTATION", "EVIDENCE_INSERT"}:
            return "segment contains a misplaced header or invalid record type", active_segment_id, segment_prev_last_hash
        if record["prev_segment_last_hash"] != segment_prev_last_hash:
            return "record does not carry its segment's prior-segment hash", active_segment_id, segment_prev_last_hash
        return None, active_segment_id, segment_prev_last_hash

    @staticmethod
    def _acquire_exclusive(lock_handle: Any, lock_timeout_seconds: float | None) -> None:
        if lock_timeout_seconds is None:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            return
        if isinstance(lock_timeout_seconds, bool) or not isinstance(lock_timeout_seconds, (int, float)):
            raise ValueError("lock_timeout_seconds must be a non-negative finite number")
        timeout = float(lock_timeout_seconds)
        if timeout != timeout or timeout < 0 or timeout == float("inf"):
            raise ValueError("lock_timeout_seconds must be a non-negative finite number")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError as error:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise JournalBusy("journal lock timeout") from error
                time.sleep(min(0.01, remaining))

    def flush(self, *, lock_timeout_seconds: float | None = None) -> None:
        """Make every journal segment durable, including any segment written before a rotation."""
        with self.lock_path.open("a+") as lock_handle:
            self._acquire_exclusive(lock_handle, lock_timeout_seconds)
            segments = self._segments()
            for path in segments:
                self._fsync_path(path)
            if segments:
                self._fsync_dir(self.segment_dir)

    def _validated_record(
        self,
        line: str | None,
        expected_sequence: int,
        expected_prev_hash: str,
        segment_id: int,
    ) -> tuple[dict[str, Any] | None, str | None]:
        if line is None:
            return None, "line is not valid UTF-8 or violates LF-only formatting"
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return None, "line is not valid JSON"

        if not isinstance(record, dict):
            return None, "record is not a JSON object"
        if set(record.keys()) != _RECORD_FIELDS:
            return None, "record fields do not match the exact schema"

        structural_reason = self._structural_reason(record, segment_id, expected_sequence)
        if structural_reason is not None:
            return None, structural_reason

        hash_reason = self._hash_reason(record)
        if hash_reason is not None:
            return None, hash_reason
        return record, None

    def _structural_reason(
        self,
        record: dict[str, Any],
        segment_id: int,
        expected_sequence: int,
    ) -> str | None:
        checks = (
            self._identifier_reason,
            self._timestamp_reason,
            self._sequence_reason,
            self._segment_reason,
            self._record_type_reason,
        )
        for check in checks:
            reason = check(record, segment_id, expected_sequence)
            if reason is not None:
                return reason
        return None

    def _identifier_reason(self, record: dict[str, Any], _segment_id: int, _sequence: int) -> str | None:
        try:
            parsed = uuid.UUID(record["record_id"])
        except (ValueError, TypeError, AttributeError):
            return "record_id is not a UUID"
        if parsed.version != 4 or str(parsed) != record["record_id"]:
            return "record_id is not canonical UUIDv4"
        return None

    def _timestamp_reason(self, record: dict[str, Any], _segment_id: int, _sequence: int) -> str | None:
        value = record["timestamp_utc"]
        if not isinstance(value, str) or _TIMESTAMP_PATTERN.fullmatch(value) is None:
            return "timestamp_utc must match the schema timestamp pattern"
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return "timestamp_utc is not a valid ISO-8601 timestamp"
        if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            return "timestamp_utc must be UTC"
        return None

    def _sequence_reason(self, record: dict[str, Any], _segment_id: int, expected_sequence: int) -> str | None:
        if isinstance(record["sequence"], bool) or not isinstance(record["sequence"], int):
            return "sequence must be an integer"
        if record["sequence"] != expected_sequence:
            return "sequence is missing, reused, or non-contiguous"
        return None

    def _segment_reason(self, record: dict[str, Any], segment_id: int, _sequence: int) -> str | None:
        value = record["segment_id"]
        if isinstance(value, bool) or not isinstance(value, int) or value != segment_id:
            return "record segment_id does not match its file"
        return None

    def _record_type_reason(self, record: dict[str, Any], _segment_id: int, _sequence: int) -> str | None:
        value = record["record_type"]
        if not isinstance(value, str) or value not in {"SEGMENT_HEADER", "DECISION_RECORDED", "STATE_MUTATION", "EVIDENCE_INSERT"}:
            return "record_type is not permitted"
        return None

    def _hash_reason(self, record: dict[str, Any]) -> str | None:
        if not self._valid_hash_or_genesis(record["prev_hash"]):
            return "prev_hash is invalid"
        if not self._valid_hash_or_genesis(record["prev_segment_last_hash"]):
            return "prev_segment_last_hash is invalid"
        if not self._valid_hash(record["record_hash"]):
            return "record_hash is invalid"
        try:
            expected_hash = self._hash_record(record)
        except (UnicodeEncodeError, TypeError, ValueError):
            return "record contains non-UTF-8 or non-serializable data"
        if record["record_hash"] != expected_hash:
            return "record_hash does not match record contents"
        if not isinstance(record["verdict"], str) or record["verdict"] not in {"", "ALLOW", "DENY"}:
            return "verdict is invalid"
        if record["record_type"] == "SEGMENT_HEADER":
            expected_empty = ("proposal_id", "run_id", "verdict", "reason", "envelope_hash")
            if any(record[field] != "" for field in expected_empty):
                return "segment header contains decision data"
            return None
        if record["verdict"] not in {"ALLOW", "DENY"}:
            return "record has no valid verdict"
        if record["record_type"] in {"STATE_MUTATION", "EVIDENCE_INSERT"} and record["verdict"] != "ALLOW":
            return f"{record['record_type']} verdict must be ALLOW"
        decision_fields = ("proposal_id", "run_id", "reason", "envelope_hash")
        if any(not isinstance(record[field], str) or not record[field] for field in decision_fields):
            return "decision record has empty required fields"
        if not self._valid_hash(record["envelope_hash"]):
            return "decision envelope_hash is invalid"
        return None

    def _validate_caller_record(self, record: object, record_type: str) -> dict[str, Any]:
        if not isinstance(record, dict):
            raise ValueError("journal input must be an object")
        control = sorted(record.keys() & _CONTROL_FIELDS)
        unknown = sorted(record.keys() - _CALLER_FIELDS - _CONTROL_FIELDS)
        if control:
            raise ValueError(f"control fields cannot be supplied by callers: {control}")
        if unknown:
            raise ValueError(f"unknown journal input fields: {unknown}")
        if set(record.keys()) != _CALLER_FIELDS:
            raise ValueError("journal input requires proposal_id, run_id, verdict, reason, and envelope_hash")
        for field in ("proposal_id", "run_id", "reason"):
            if not isinstance(record[field], str) or not record[field]:
                raise ValueError(f"{field} must be a non-empty string")
            try:
                record[field].encode("utf-8")
            except UnicodeEncodeError as error:
                raise ValueError(f"{field} must be valid UTF-8") from error
        if record_type in {"STATE_MUTATION", "EVIDENCE_INSERT"} and record["verdict"] != "ALLOW":
            raise ValueError(f"{record_type} verdict must be ALLOW")
        if record["verdict"] not in {"ALLOW", "DENY"}:
            raise ValueError("verdict must be ALLOW or DENY")
        if not self._valid_hash(record["envelope_hash"]):
            raise ValueError("envelope_hash must be a SHA-256 hex digest")
        return record

    def _active_position(self, last_hash: str) -> _JournalPosition:
        position = self._active_position_without_validation(last_hash)
        if position is None:
            return _JournalPosition(
                segment_id=1,
                path=self._segment_path(1),
                prev_segment_last_hash="genesis",
                last_hash=last_hash,
                last_sequence=0,
                size=0,
                writable=True,
                needs_header=True,
            )
        return position

    @staticmethod
    def _read_segment_lines(path: Path) -> list[str]:
        """Read one segment using byte-level LF framing so Unicode separators stay inside JSON strings."""
        data = path.read_bytes()
        if not data:
            return []
        if not data.endswith(b"\n"):
            raise JournalCorrupt("active journal segment does not end with LF")
        lines: list[str] = []
        for raw_line in data.split(b"\n")[:-1]:
            if b"\r" in raw_line:
                raise JournalCorrupt("active journal segment contains a CR byte")
            try:
                lines.append(raw_line.decode("utf-8"))
            except UnicodeDecodeError as error:
                raise JournalCorrupt("active journal segment contains invalid UTF-8") from error
        return lines

    def _active_position_without_validation(self, last_hash: str = "genesis") -> _JournalPosition | None:
        segments = self._segments()
        if not segments:
            return None
        path = segments[-1]
        lines = self._read_segment_lines(path)
        if not lines:
            raise JournalCorrupt("active journal segment is empty")
        segment_id = self._segment_id(path)
        header = json.loads(lines[0])
        last = json.loads(lines[-1])
        return _JournalPosition(
            segment_id=segment_id,
            path=path,
            prev_segment_last_hash=header["prev_segment_last_hash"],
            last_hash=last_hash,
            last_sequence=last["sequence"],
            size=path.stat().st_size,
            writable=bool(path.stat().st_mode & 0o200),
            needs_header=False,
        )

    def _records_for_append(
        self,
        record: dict[str, Any],
        position: _JournalPosition,
        record_type: str,
    ) -> tuple[Path, list[dict[str, Any]]]:
        exists = position.path.exists()
        next_sequence = position.last_sequence + 1
        candidate = self._decision_record(
            record,
            record_type,
            next_sequence,
            position.segment_id,
            position.prev_segment_last_hash,
            position.last_hash,
        )
        needs_rotation = not exists or not position.writable
        if exists and not needs_rotation and position.size + len(self._canonical_bytes(candidate)) > self.max_segment_bytes:
            needs_rotation = True

        if not needs_rotation:
            return position.path, [candidate]

        segment_id = position.segment_id if not exists else position.segment_id + 1
        prev_segment_last_hash = position.prev_segment_last_hash if not exists else position.last_hash
        header = self._header_record(
            segment_id,
            prev_segment_last_hash,
            position.last_hash,
            next_sequence,
        )
        entry = self._decision_record(
            record,
            record_type,
            next_sequence + 1,
            segment_id,
            prev_segment_last_hash,
            header["record_hash"],
        )
        header_size = len(self._canonical_bytes(header))
        entry_size = len(self._canonical_bytes(entry))
        if entry_size > self.max_segment_bytes:
            raise ValueError("record is larger than max_segment_bytes")
        if header_size > self.max_segment_bytes or header_size + entry_size > self.max_segment_bytes:
            raise ValueError("segment header plus record exceeds max_segment_bytes")
        if exists:
            os.chmod(position.path, 0o400)
        return self._segment_path(segment_id), [header, entry]

    def _decision_record(
        self,
        record: dict[str, Any],
        record_type: str,
        sequence: int,
        segment_id: int,
        prev_segment_last_hash: str,
        prev_hash: str,
    ) -> dict[str, Any]:
        entry = {
            "record_id": str(uuid.uuid4()),
            "timestamp_utc": self._timestamp(),
            "record_type": record_type,
            "sequence": sequence,
            "segment_id": segment_id,
            "prev_segment_last_hash": prev_segment_last_hash,
            "proposal_id": record["proposal_id"],
            "run_id": record["run_id"],
            "verdict": record["verdict"],
            "reason": record["reason"],
            "envelope_hash": record["envelope_hash"],
            "prev_hash": prev_hash,
        }
        entry["record_hash"] = self._hash_record(entry)
        return entry

    def _header_record(
        self,
        segment_id: int,
        prev_segment_last_hash: str,
        prev_hash: str,
        sequence: int,
    ) -> dict[str, Any]:
        entry = {
            "record_id": str(uuid.uuid4()),
            "timestamp_utc": self._timestamp(),
            "record_type": "SEGMENT_HEADER",
            "sequence": sequence,
            "segment_id": segment_id,
            "prev_segment_last_hash": prev_segment_last_hash,
            "proposal_id": "",
            "run_id": "",
            "verdict": "",
            "reason": "",
            "envelope_hash": "",
            "prev_hash": prev_hash,
        }
        entry["record_hash"] = self._hash_record(entry)
        return entry

    def _write_line(self, path: Path, record: dict[str, Any]) -> None:
        data = self._canonical_bytes(record)
        flags = os.O_WRONLY | os.O_APPEND
        if not path.exists():
            flags |= os.O_CREAT | os.O_EXCL
        fd = os.open(path, flags, 0o640)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("journal short write wrote zero bytes")
                view = view[written:]
        finally:
            os.close(fd)

    def _seal_segments(self) -> None:
        for path in self._segments():
            try:
                os.chmod(path, 0o400)
            except OSError as error:
                raise JournalCorrupt(f"failed to seal damaged segment {path.name}") from error

    def _segments(self) -> list[Path]:
        segments: list[tuple[int, Path]] = []
        for path in self.segment_dir.iterdir():
            match = _SEGMENT_PATTERN.match(path.name)
            if match:
                segments.append((int(match.group(1)), path))
        return [path for _, path in sorted(segments)]

    def _iter_lines(self, start_index: int = 1):
        global_index = start_index
        for path in self._segments():
            segment_id = self._segment_id(path)
            data = path.read_bytes()
            if not data:
                yield global_index, segment_id, 1, None
                global_index += 1
                continue
            has_final_lf = data.endswith(b"\n")
            raw_lines = data.split(b"\n")
            if has_final_lf:
                raw_lines = raw_lines[:-1]
            for segment_line, raw_line in enumerate(raw_lines, 1):
                last_without_lf = segment_line == len(raw_lines) and not has_final_lf
                if b"\r" in raw_line or last_without_lf:
                    yield global_index, segment_id, segment_line, None
                else:
                    try:
                        yield global_index, segment_id, segment_line, raw_line.decode("utf-8")
                    except UnicodeDecodeError:
                        yield global_index, segment_id, segment_line, None
                global_index += 1

    def _segment_path(self, segment_id: int) -> Path:
        return self.segment_dir / f"journal-{segment_id:06d}.jsonl"

    @staticmethod
    def _segment_id(path: Path) -> int:
        match = _SEGMENT_PATTERN.match(path.name)
        if match is None:
            raise ValueError(f"invalid journal segment name: {path.name}")
        return int(match.group(1))

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

    @staticmethod
    def _canonical_bytes(record: dict[str, Any]) -> bytes:
        serialized = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ) + "\n"
        return serialized.encode("utf-8")

    @staticmethod
    def _hash_record(record: dict[str, Any]) -> str:
        hashed = {key: value for key, value in record.items() if key != "record_hash"}
        return hashlib.sha256(Journal._canonical_bytes(hashed)).hexdigest()

    @staticmethod
    def _valid_hash(value: object) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None

    @staticmethod
    def _valid_hash_or_genesis(value: object) -> bool:
        return value == "genesis" or Journal._valid_hash(value)

    @staticmethod
    def _fsync_path(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
