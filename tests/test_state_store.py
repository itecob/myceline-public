from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import jsonschema
import pytest

from myceline.journal import Journal
from myceline.state_store import (
    StateAlreadyExists,
    StateConflict,
    StateNotFound,
    StateStore,
    StateWriteDenied,
)


def make_store(tmp_path: Path) -> tuple[StateStore, Journal]:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    return store, journal


def test_create_and_get(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    created = store.create("run-1", {"phase": "new"}, "orchestrator")
    loaded = store.get("run-1")

    assert created.version == 1
    assert loaded == created
    assert loaded.state == {"phase": "new"}


def test_compare_and_swap_success(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    store.create("run-1", {"phase": "new"}, "orchestrator")
    updated = store.compare_and_swap("run-1", 1, {"phase": "running"}, "orchestrator")

    assert updated.version == 2
    assert store.get("run-1").state == {"phase": "running"}


def test_stale_version_conflicts_without_mutation(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    store.create("run-1", {"phase": "new"}, "orchestrator")
    store.compare_and_swap("run-1", 1, {"phase": "running"}, "orchestrator")

    with pytest.raises(StateConflict) as error:
        store.compare_and_swap("run-1", 1, {"phase": "stale"}, "orchestrator")

    assert error.value.current_version == 2
    assert store.get("run-1").state == {"phase": "running"}


def test_state_survives_restart(tmp_path) -> None:
    store, journal = make_store(tmp_path)
    store.create("run-1", {"phase": "new"}, "orchestrator")
    store.compare_and_swap("run-1", 1, {"phase": "running"}, "orchestrator")
    store.close()

    reopened = StateStore(tmp_path / "state.sqlite3", journal)
    assert reopened.get("run-1").version == 2
    assert reopened.get("run-1").state == {"phase": "running"}


def test_every_accepted_write_is_journaled(tmp_path) -> None:
    store, journal = make_store(tmp_path)
    store.create("run-1", {"n": 0}, "orchestrator")
    store.compare_and_swap("run-1", 1, {"n": 1}, "orchestrator")
    store.compare_and_swap("run-1", 2, {"n": 2}, "orchestrator")

    records = [r for r in journal.records() if r["record_type"] == "STATE_MUTATION"]
    assert len(records) == 3
    assert records[-1]["proposal_id"] == "run-1"
    assert "prev_version=2" in records[-1]["reason"]
    assert "new_version=3" in records[-1]["reason"]
    assert journal.validate() is True


def test_state_mutation_journal_record_matches_schema(tmp_path) -> None:
    store, journal = make_store(tmp_path)
    store.create("run-1", {"n": 0}, "orchestrator")
    schema = json.loads(Path("policy/schemas/journal-record.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    for record in journal.records():
        validator.validate(record)


def test_unauthorized_writer_is_denied(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal, authorize_write=lambda _p, _o: False)

    with pytest.raises(StateWriteDenied):
        store.create("run-1", {"n": 0}, "model")


def test_journal_failure_rolls_back_state(tmp_path) -> None:
    class FailJournal:
        def append(self, *_args, **_kwargs):
            raise RuntimeError("journal unavailable")

    store = StateStore(tmp_path / "state.sqlite3", FailJournal())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="journal unavailable"):
        store.create("run-1", {"n": 0}, "orchestrator")
    with pytest.raises(StateNotFound):
        store.get("run-1")


def test_version_skip_is_rejected(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    store.create("run-1", {"n": 0}, "orchestrator")
    with pytest.raises(StateConflict):
        store.compare_and_swap("run-1", 5, {"n": 5}, "orchestrator")


def test_parallel_objects_are_isolated(tmp_path) -> None:
    store, journal = make_store(tmp_path)
    store.create("left", {"n": 0}, "orchestrator")
    store.create("right", {"n": 0}, "orchestrator")

    barrier = threading.Barrier(2)
    results: list[str] = []

    def worker(object_id: str) -> None:
        local = StateStore(tmp_path / "state.sqlite3", journal)
        barrier.wait()
        local.compare_and_swap(object_id, 1, {"n": 1}, "orchestrator")
        results.append(object_id)

    threads = [
        threading.Thread(target=worker, args=("left",)),
        threading.Thread(target=worker, args=("right",)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert set(results) == {"left", "right"}
    assert store.get("left").state == {"n": 1}
    assert store.get("right").state == {"n": 1}


def test_join_has_exactly_one_writer(tmp_path) -> None:
    store, journal = make_store(tmp_path)
    store.create("join", {"n": 0}, "orchestrator")
    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        local = StateStore(tmp_path / "state.sqlite3", journal)
        barrier.wait()
        try:
            local.compare_and_swap("join", 1, {"n": 1}, "orchestrator")
            result = "WIN"
        except StateConflict:
            result = "CONFLICT"
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker), threading.Thread(target=worker)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(outcomes) == ["CONFLICT", "WIN"]
    assert store.get("join").version == 2


def test_concurrent_cas_has_exactly_one_winner_for_100_trials(tmp_path) -> None:
    store, journal = make_store(tmp_path)

    for trial in range(100):
        object_id = f"race-{trial}"
        store.create(object_id, {"n": 0}, "orchestrator")
        barrier = threading.Barrier(2)
        outcomes: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            local = StateStore(tmp_path / "state.sqlite3", journal)
            barrier.wait()
            try:
                local.compare_and_swap(object_id, 1, {"n": 1}, "orchestrator")
                result = "WIN"
            except StateConflict:
                result = "CONFLICT"
            with lock:
                outcomes.append(result)

        threads = [threading.Thread(target=worker), threading.Thread(target=worker)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sorted(outcomes) == ["CONFLICT", "WIN"]


def test_non_finite_state_is_rejected(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    with pytest.raises(ValueError, match="UTF-8 JSON-serializable"):
        store.create("run-1", {"value": float("nan")}, "orchestrator")


def test_cas_journal_failure_rolls_back(tmp_path) -> None:
    class FailAfterCreate:
        def __init__(self, journal: Journal) -> None:
            self.journal = journal
            self.fail = False
        @property
        def fsync_policy(self):
            return "always"
        def append(self, *args, **kwargs):
            if self.fail:
                raise RuntimeError("journal unavailable")
            return self.journal.append(*args, **kwargs)

    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    proxy = FailAfterCreate(journal)
    store = StateStore(tmp_path / "state.sqlite3", proxy)  # type: ignore[arg-type]
    store.create("run-1", {"n": 0}, "orchestrator")
    proxy.fail = True
    with pytest.raises(RuntimeError, match="journal unavailable"):
        store.compare_and_swap("run-1", 1, {"n": 1}, "orchestrator")
    assert store.get("run-1").version == 1


def test_cas_unauthorized_principal_is_denied(tmp_path) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    allowed = {"orchestrator"}
    store = StateStore(tmp_path / "state.sqlite3", journal, authorize_write=lambda p, _o: p in allowed)
    store.create("run-1", {"n": 0}, "orchestrator")
    allowed.clear()
    with pytest.raises(StateWriteDenied):
        store.compare_and_swap("run-1", 1, {"n": 1}, "orchestrator")
    assert store.get("run-1").version == 1


def test_create_batch_journal_flush_failure_rolls_back(tmp_path, monkeypatch) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)

    def fail_flush() -> None:
        raise OSError("simulated journal flush failure")

    monkeypatch.setattr(journal, "flush", fail_flush)
    with pytest.raises(OSError, match="journal flush failure"):
        store.create("run-1", {"n": 0}, "orchestrator")
    with pytest.raises(StateNotFound):
        store.get("run-1")


def test_create_rejects_non_json_native_state(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    with pytest.raises(ValueError, match="keys must be strings"):
        store.create("run-1", {1: "v"}, "orchestrator")
    with pytest.raises(ValueError, match="JSON-native"):
        store.create("run-2", {"tuple": (1, 2)}, "orchestrator")


def test_cas_batch_journal_flush_failure_rolls_back(tmp_path, monkeypatch) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch")
    store = StateStore(tmp_path / "state.sqlite3", journal)
    store.create("run-1", {"n": 0}, "orchestrator")

    def fail_flush() -> None:
        raise OSError("simulated journal flush failure")

    monkeypatch.setattr(journal, "flush", fail_flush)
    with pytest.raises(OSError, match="journal flush failure"):
        store.compare_and_swap("run-1", 1, {"n": 1}, "orchestrator")
    assert store.get("run-1").version == 1
    assert store.get("run-1").state == {"n": 0}


def test_state_survives_subprocess_restart(tmp_path) -> None:
    store, _journal = make_store(tmp_path)
    store.create("run-1", {"phase": "new"}, "orchestrator")
    store.compare_and_swap("run-1", 1, {"phase": "running"}, "orchestrator")
    store.close()
    repo = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo / "src") + os.pathsep + env.get("PYTHONPATH", "")
    code = (
        "import json, sys; from pathlib import Path; "
        "from myceline.journal import Journal; from myceline.state_store import StateStore; "
        "base = Path(sys.argv[1]); journal = Journal(base / 'journal', fsync_policy='batch'); "
        "store = StateStore(base / 'state.sqlite3', journal); record = store.get('run-1'); "
        "print(json.dumps({'version': record.version, 'state': record.state}))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path)], env=env, text=True, capture_output=True, check=True
    )
    assert json.loads(result.stdout) == {"version": 2, "state": {"phase": "running"}}


def test_cas_produced_state_mutation_matches_schema(tmp_path) -> None:
    store, journal = make_store(tmp_path)
    store.create("run-1", {"n": 0}, "orchestrator")
    store.compare_and_swap("run-1", 1, {"n": 1}, "orchestrator")
    schema = json.loads(Path("policy/schemas/journal-record.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    mutations = [r for r in journal.records() if r["record_type"] == "STATE_MUTATION"]
    assert len(mutations) == 2
    for entry in mutations:
        validator.validate(entry)


def _rotation_decision(number: int) -> dict[str, str]:
    return {
        "proposal_id": f"rotation-{number}",
        "run_id": "independent-writer",
        "verdict": "ALLOW",
        "reason": f"independent rotation record {number}",
        "envelope_hash": f"{number + 1:064x}",
    }


def _rotate_once(journal: Journal) -> str:
    before = [path.name for path in journal._segments()]
    for number in range(50):
        journal.append(_rotation_decision(number))
        after = [path.name for path in journal._segments()]
        if len(after) > len(before):
            return before[-1]
    raise AssertionError("independent appender did not rotate the journal")


def test_batch_flush_syncs_mutation_segment_after_independent_rotation(tmp_path, monkeypatch) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch", max_segment_bytes=1800)
    store = StateStore(tmp_path / "state.sqlite3", journal)
    synced: list[str] = []
    original_fsync = journal._fsync_path
    monkeypatch.setattr(journal, "_fsync_path", lambda path: (synced.append(Path(path).name), original_fsync(path))[1])
    original_flush = journal.flush
    rotated: list[str] = []

    def flush_after_rotation() -> None:
        rotated.append(_rotate_once(journal))
        original_flush()

    monkeypatch.setattr(journal, "flush", flush_after_rotation)
    created = store.create("run-1", {"phase": "new"}, "orchestrator")
    assert rotated
    containing = rotated[0]
    assert created.last_journal_record_hash in (journal.segment_dir / containing).read_text(encoding="utf-8")
    assert containing in synced


def test_batch_flush_fsync_failure_on_rotated_mutation_segment_rolls_back(tmp_path, monkeypatch) -> None:
    journal = Journal(tmp_path / "journal", fsync_policy="batch", max_segment_bytes=1800)
    store = StateStore(tmp_path / "state.sqlite3", journal)
    original_fsync = journal._fsync_path
    original_flush = journal.flush

    def flush_with_rotation_and_failure() -> None:
        containing = _rotate_once(journal)

        def failing_fsync(path: Path) -> None:
            if Path(path).name == containing:
                raise OSError("simulated fsync failure on mutation segment")
            original_fsync(path)

        monkeypatch.setattr(journal, "_fsync_path", failing_fsync)
        original_flush()

    monkeypatch.setattr(journal, "flush", flush_with_rotation_and_failure)
    with pytest.raises(OSError, match="simulated fsync failure on mutation segment"):
        store.create("run-1", {"phase": "new"}, "orchestrator")
    with pytest.raises(StateNotFound):
        store.get("run-1")


def test_shared_journal_state_and_evidence_sync_their_mutation_segments(tmp_path, monkeypatch) -> None:
    from myceline.evidence_store import EvidenceStore, Provenance

    journal = Journal(tmp_path / "journal", fsync_policy="batch", max_segment_bytes=1800)
    state_store = StateStore(tmp_path / "state.sqlite3", journal)
    evidence_store = EvidenceStore(tmp_path / "evidence.sqlite3", journal)
    synced: list[str] = []
    original_fsync = journal._fsync_path
    monkeypatch.setattr(journal, "_fsync_path", lambda path: (synced.append(Path(path).name), original_fsync(path))[1])
    original_flush = journal.flush
    rotated: list[str] = []

    def flush_after_rotation() -> None:
        rotated.append(_rotate_once(journal))
        original_flush()

    monkeypatch.setattr(journal, "flush", flush_after_rotation)
    created = state_store.create("run-1", {"phase": "new"}, "orchestrator")
    inserted = evidence_store.insert(
        "claim-1", {"value": 1}, Provenance("executor", "tool_result", "2026-12-15T12:00:00Z"), "trusted", "executor"
    )
    assert len(rotated) == 2
    assert created.last_journal_record_hash in (journal.segment_dir / rotated[0]).read_text(encoding="utf-8")
    assert inserted.last_journal_record_hash in (journal.segment_dir / rotated[1]).read_text(encoding="utf-8")
    assert set(rotated) <= set(synced)
