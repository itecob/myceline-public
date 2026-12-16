from __future__ import annotations

import json
import os
import re
import jsonschema
from pathlib import Path
from typing import Any

import pytest

from myceline.journal import Journal, JournalCorrupt
from myceline.types import JournalValidation


def record(number: int = 1) -> dict[str, str]:
    return {
        "proposal_id": f"proposal-{number}",
        "run_id": "run-001",
        "verdict": "ALLOW" if number % 2 else "DENY",
        "reason": f"test reason {number}",
        "envelope_hash": f"{number:064x}",
    }


def segment_files(journal: Journal) -> list[Path]:
    return sorted(journal.segment_dir.glob("journal-*.jsonl"))


def segment_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def decision_records(journal: Journal) -> list[dict[str, Any]]:
    return [
        record
        for record in journal.records()
        if record["record_type"] == "DECISION_RECORDED"
    ]


def tamper_first_decision(journal: Journal) -> None:
    for path in segment_files(journal):
        lines = segment_lines(path)
        for index, line in enumerate(lines):
            parsed = json.loads(line)
            if parsed["record_type"] != "DECISION_RECORDED":
                continue
            parsed["reason"] = "tampered"
            lines[index] = json.dumps(parsed, separators=(",", ":"))
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    raise AssertionError("no decision record found")


def append_raw(journal: Journal, parsed: dict[str, Any]) -> None:
    path = segment_files(journal)[-1]
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(parsed, separators=(",", ":")) + "\n")


def last_valid_record(journal: Journal) -> dict[str, Any]:
    valid_lines: list[dict[str, Any]] = []
    for path in segment_files(journal):
        for line in segment_lines(path):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                break
            valid_lines.append(record)
    return valid_lines[-1]


def test_empty_journal_validates(tmp_path) -> None:
    journal = Journal(tmp_path / "journal")
    assert journal.validate() is True
    assert journal.validate_detailed() == JournalValidation(True)


def test_one_thousand_appends_produce_valid_chain(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", max_segment_bytes=1200, fsync_policy="batch")

    for number in range(1, 1001):
        journal.append(record(number))

    validation = journal.validate_detailed()
    assert validation.valid is True
    assert len(journal.records()) > 1000
    assert decision_records(journal)[-1]["sequence"] == len(journal.records())


def test_torn_or_invalid_tail_is_detected_without_truncation(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    journal.append(record(2))
    before = segment_files(journal)[-1].read_bytes()

    with segment_files(journal)[-1].open("a", encoding="utf-8") as handle:
        handle.write('{"record_id": "torn"')

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 4

    with pytest.raises(JournalCorrupt):
        journal.append(record(3))

    assert segment_files(journal)[-1].read_bytes()[: len(before)] == before
    assert all(path.stat().st_mode & 0o200 == 0 for path in segment_files(journal))


def test_sealed_prior_segment_is_not_owner_writable(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", max_segment_bytes=1200, fsync_policy="batch")
    journal.append(record(1))
    journal.append(record(2))

    sealed = segment_files(journal)[0]
    assert sealed.stat().st_mode & 0o200 == 0

    with pytest.raises(PermissionError):
        with sealed.open("a", encoding="utf-8"):
            pass


def test_byte_tampering_reports_correct_global_line(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    for number in range(1, 4):
        journal.append(record(number))

    files = segment_files(journal)
    second = json.loads(segment_lines(files[0])[1])
    second["reason"] = "tampered"
    lines = segment_lines(files[0])
    lines[1] = json.dumps(second, separators=(",", ":"))
    files[0].write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_rotation_preserves_chain_and_prior_segment_hash(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", max_segment_bytes=1200, fsync_policy="batch")
    journal.append(record(1))
    journal.append(record(2))

    records = journal.records()
    second_header = next(
        parsed
        for parsed in records
        if parsed["record_type"] == "SEGMENT_HEADER" and parsed["segment_id"] == 2
    )
    first_segment_records = [
        parsed for parsed in records if parsed["segment_id"] == 1
    ]
    assert second_header["prev_segment_last_hash"] == first_segment_records[-1]["record_hash"]
    assert second_header["prev_hash"] == first_segment_records[-1]["record_hash"]
    assert journal.validate() is True


def test_sequence_numbers_are_contiguous_across_segments(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", max_segment_bytes=1200, fsync_policy="batch")
    for number in range(1, 6):
        journal.append(record(number))

    sequences = [record["sequence"] for record in journal.records()]
    assert sequences == list(range(1, len(sequences) + 1))


def test_fsync_policy_always_calls_fsync(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    fsync_calls: list[int] = []

    def fake_fsync(fd: int) -> None:
        fsync_calls.append(fd)

    monkeypatch.setattr("myceline.journal.os.fsync", fake_fsync)
    journal = Journal(tmp_path / "journal", fsync_policy="always")
    journal.append(record(1))

    assert len(fsync_calls) == 2


def test_fsync_policy_batch_fsyncs_on_explicit_flush(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fsync_calls: list[int] = []

    def fake_fsync(fd: int) -> None:
        fsync_calls.append(fd)

    monkeypatch.setattr("myceline.journal.os.fsync", fake_fsync)
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    assert fsync_calls == []

    journal.flush()
    assert len(fsync_calls) == 2


def test_forged_prev_hash_is_detected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    forged = dict(last_valid_record(journal))
    forged["record_id"] = "00000000-0000-4000-8000-000000000000"
    forged["sequence"] = 2
    forged["prev_hash"] = "0" * 64
    forged["record_hash"] = "0" * 64
    append_raw(journal, forged)

    assert journal.validate() is False


def test_replayed_sequence_is_detected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    journal.append(record(2))
    forged = dict(last_valid_record(journal))
    forged["sequence"] = 1
    forged["record_hash"] = "0" * 64
    append_raw(journal, forged)

    assert journal.validate() is False


def test_extra_field_tampering_is_detected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["unexpected"] = True
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert journal.validate() is False


def test_journal_append_failure_prevents_gate_execution(
    tmp_path,
    allow_fixture: dict,
    executor_calls: list,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from myceline.gate import Gate
    from myceline.policy import PolicyEngine
    from myceline.registry import Registry

    journal = Journal(tmp_path / "journal")
    gate = Gate(
        policy=PolicyEngine(Registry()),
        journal=journal,
        executor=executor_calls.append,
    )

    def fail_append(*_args, **_kwargs):
        raise JournalCorrupt("simulated append failure")

    monkeypatch.setattr(journal, "append", fail_append)

    with pytest.raises(JournalCorrupt):
        gate.dispatch(allow_fixture)

    assert executor_calls == []


def test_caller_supplied_control_fields_are_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal")
    invalid = record(1)
    invalid["sequence"] = 99

    with pytest.raises(ValueError, match="control fields"):
        journal.append(invalid)


def test_record_larger_than_segment_limit_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", max_segment_bytes=4096, fsync_policy="batch")
    oversized = record(1)
    oversized["reason"] = "x" * 8192

    with pytest.raises(ValueError, match="larger than max_segment_bytes"):
        journal.append(oversized)


def test_invalid_constructor_arguments_are_rejected(tmp_path) -> None:
    with pytest.raises(ValueError):
        Journal(tmp_path / "journal", max_segment_bytes=0)
    with pytest.raises(ValueError):
        Journal(tmp_path / "journal", fsync_policy="never")


def test_segment_ids_must_start_at_one(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    header = journal._header_record(2, "genesis", "genesis", 1)
    (journal.segment_dir / "journal-000002.jsonl").write_bytes(journal._canonical_bytes(header))

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 1


def test_segment_ids_must_not_skip(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    last = last_valid_record(journal)
    header = journal._header_record(3, last["record_hash"], last["record_hash"], last["sequence"] + 1)
    (journal.segment_dir / "journal-000003.jsonl").write_bytes(journal._canonical_bytes(header))

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 3


def test_malformed_on_disk_types_are_reported_not_raised(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["record_type"] = []
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_float_segment_id_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["segment_id"] = 1.0
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_missing_final_lf_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    path.write_bytes(path.read_bytes().rstrip(b"\n"))

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_crlf_is_rejected_at_exact_line(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    lines = path.read_bytes().split(b"\n")
    lines[1] = lines[1] + b"\r"
    path.write_bytes(b"\n".join(lines))

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_fsync_failure_propagates(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_fsync(_fd: int) -> None:
        raise OSError("simulated fsync failure")

    monkeypatch.setattr("myceline.journal.os.fsync", fail_fsync)
    journal = Journal(tmp_path / "journal", fsync_policy="always")

    with pytest.raises(OSError, match="simulated fsync failure"):
        journal.append(record(1))


def schema_validator() -> jsonschema.Draft202012Validator:
    schema = json.loads(Path("policy/schemas/journal-record.schema.json").read_text())
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


def test_date_time_format_checker_is_registered() -> None:
    assert "date-time" in jsonschema.FormatChecker().checkers


def test_generated_records_match_schema_artifact(tmp_path) -> None:
    validator = schema_validator()
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))

    for generated in journal.records():
        validator.validate(generated)


def test_missing_field_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    del parsed["reason"]
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_wrong_type_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["sequence"] = "2"
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_invalid_utf8_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    data = path.read_bytes().replace(b'"ALLOW"', b'"\xff"')
    path.write_bytes(data)

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_seal_failure_is_explicit(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    tamper_first_decision(journal)

    def fail_chmod(*_args, **_kwargs):
        raise OSError("simulated chmod failure")

    monkeypatch.setattr("myceline.journal.os.chmod", fail_chmod)
    with pytest.raises(JournalCorrupt, match="failed to seal"):
        journal.append(record(2))


def test_directory_fsync_failure_propagates(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="always")

    def fail_dir(_path):
        raise OSError("simulated directory fsync failure")

    monkeypatch.setattr(journal, "_fsync_dir", fail_dir)
    with pytest.raises(OSError, match="directory fsync"):
        journal.append(record(1))


def test_parseable_but_non_schema_timestamp_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["timestamp_utc"] = "20261215T123456Z"
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_schema_artifact_rejects_invalid_decision_record() -> None:
    invalid = {
        "record_id": "00000000-0000-4000-8000-000000000000",
        "timestamp_utc": "2026-12-15T12:00:00Z",
        "record_type": "DECISION_RECORDED",
        "sequence": 2,
        "segment_id": 1,
        "prev_segment_last_hash": "genesis",
        "proposal_id": "",
        "run_id": "run-001",
        "verdict": "ALLOW",
        "reason": "ok",
        "envelope_hash": "0" * 64,
        "prev_hash": "genesis",
        "record_hash": "0" * 64,
    }
    with pytest.raises(jsonschema.ValidationError):
        schema_validator().validate(invalid)


def test_short_write_is_retried_until_complete(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_write = os.write
    calls: list[int] = []

    def short_write(fd: int, data) -> int:
        chunk = bytes(data)[:7]
        calls.append(len(chunk))
        return real_write(fd, chunk)

    monkeypatch.setattr("myceline.journal.os.write", short_write)
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))

    assert len(calls) > 1
    assert journal.validate() is True


def test_zero_short_write_fails_closed(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    def zero_write(_fd: int, _data) -> int:
        return 0

    monkeypatch.setattr("myceline.journal.os.write", zero_write)
    journal = Journal(tmp_path / "journal", fsync_policy="batch")

    with pytest.raises(OSError, match="short write"):
        journal.append(record(1))


def test_lone_surrogate_is_reported_not_raised(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["reason"] = "\ud800"
    parsed["record_hash"] = "0" * 64
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, ensure_ascii=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_deleted_segment_is_detected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", max_segment_bytes=1200, fsync_policy="batch")
    for number in range(1, 4):
        journal.append(record(number))
    assert len(segment_files(journal)) > 1

    segment_files(journal)[0].unlink()
    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 1


def test_schema_artifact_rejects_terminal_newline_hash() -> None:
    invalid = {
        "record_id": "00000000-0000-4000-8000-000000000000",
        "timestamp_utc": "2026-12-15T12:00:00Z",
        "record_type": "DECISION_RECORDED",
        "sequence": 2,
        "segment_id": 1,
        "prev_segment_last_hash": "genesis",
        "proposal_id": "p",
        "run_id": "r",
        "verdict": "ALLOW",
        "reason": "ok",
        "envelope_hash": "0" * 64 + "\n",
        "prev_hash": "genesis",
        "record_hash": "0" * 64,
    }
    with pytest.raises(jsonschema.ValidationError):
        schema_validator().validate(invalid)


def test_schema_and_runtime_reject_impossible_timestamp(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1))
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["timestamp_utc"] = "2026-02-30T12:00:00Z"
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2

    with pytest.raises(jsonschema.ValidationError):
        schema_validator().validate(parsed)


def test_state_mutation_requires_allow(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    bad = record(1)
    bad["verdict"] = "DENY"
    with pytest.raises(ValueError, match="STATE_MUTATION verdict"):
        journal.append(bad, record_type="STATE_MUTATION")


def test_on_disk_state_mutation_with_deny_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1), record_type="STATE_MUTATION")
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["verdict"] = "DENY"
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


def test_evidence_insert_requires_allow(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    bad = record(1)
    bad["verdict"] = "DENY"
    with pytest.raises(ValueError, match="EVIDENCE_INSERT verdict"):
        journal.append(bad, record_type="EVIDENCE_INSERT")


def test_on_disk_evidence_insert_with_deny_is_rejected(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    journal.append(record(1), record_type="EVIDENCE_INSERT")
    path = segment_files(journal)[0]
    parsed = json.loads(segment_lines(path)[1])
    parsed["verdict"] = "DENY"
    parsed["record_hash"] = journal._hash_record(parsed)
    lines = segment_lines(path)
    lines[1] = json.dumps(parsed, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    validation = journal.validate_detailed()
    assert validation.valid is False
    assert validation.first_bad_index == 2


@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
def test_unicode_line_separators_round_trip_and_allow_later_appends(tmp_path, separator: str) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    first = record(1)
    first["reason"] = f"before{separator}after"
    journal.append(first)
    assert journal.validate_detailed().valid is True
    assert decision_records(journal)[0]["reason"] == f"before{separator}after"
    journal.append(record(2))
    journal.flush()
    reopened = Journal(tmp_path / "journal", fsync_policy="batch")
    reopened.append(record(3))
    assert [r["reason"] for r in decision_records(reopened)] == [f"before{separator}after", "test reason 2", "test reason 3"]


def test_flush_fsyncs_every_segment_under_journal_lock(tmp_path, monkeypatch) -> None:
    import myceline.journal as journal_module

    journal = Journal(tmp_path / "journal", fsync_policy="batch", max_segment_bytes=1800)
    for number in range(1, 13):
        journal.append(record(number))
    segments = [path.name for path in journal._segments()]
    assert len(segments) >= 2
    synced: list[str] = []
    synced_dirs: list[str] = []
    lock_calls: list[int] = []
    original_fsync = journal._fsync_path
    original_dir = journal._fsync_dir
    real_flock = journal_module.fcntl.flock

    def tracking_fsync(path: Path) -> None:
        synced.append(Path(path).name)
        original_fsync(path)

    def tracking_dir(path: Path) -> None:
        synced_dirs.append(Path(path).name)
        original_dir(path)

    def tracking_flock(fd: int, operation: int) -> None:
        lock_calls.append(operation)
        real_flock(fd, operation)

    monkeypatch.setattr(journal, "_fsync_path", tracking_fsync)
    monkeypatch.setattr(journal, "_fsync_dir", tracking_dir)
    monkeypatch.setattr(journal_module.fcntl, "flock", tracking_flock)
    journal.flush()
    assert lock_calls == [journal_module.fcntl.LOCK_EX]
    assert synced == segments
    assert synced_dirs == [journal.segment_dir.name]
