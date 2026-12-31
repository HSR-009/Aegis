"""Automated tests for thread-safe atomic JSON storage reliability."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from engine.incident_store import add_incident, load_incidents, save_incidents
from engine.json_storage import CorruptedStorageError, StorageError
from parser.event_schema import Event
from parser.event_store import load_events, save_event


def test_concurrent_event_writes_preserve_every_event_and_duplicates(tmp_path: Path):
    store_path = tmp_path / "events.json"
    num_threads = 6
    events_per_thread = 10
    barrier = threading.Barrier(num_threads)
    errors: list[Exception] = []
    ts = datetime(2026, 7, 1, 10, 0, 0)

    def worker(worker_id: int) -> None:
        try:
            barrier.wait()
            for _ in range(events_per_thread):
                # Identical content across events to confirm no deduplication.
                ev = Event(
                    timestamp=ts,
                    event_type="SSH_FAILED_LOGIN",
                    source_ip="10.0.0.5",
                    dest_ip=None,
                    user="root",
                    host="target-host",
                    raw="identical line",
                )
                save_event(ev, path=store_path)
        except Exception as exc:  # pragma: no cover - captured for assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    loaded = load_events(path=store_path)
    expected_total = num_threads * events_per_thread
    assert len(loaded) == expected_total
    assert len({e["event_id"] for e in loaded}) == expected_total


def test_concurrent_reads_always_observe_valid_json_snapshots(tmp_path: Path):
    store_path = tmp_path / "events.json"
    stop = threading.Event()
    errors: list[Exception] = []
    snapshots_seen: list[int] = []
    ts = datetime(2026, 7, 1, 10, 0, 0)

    def writer() -> None:
        try:
            for idx in range(25):
                save_event(
                    Event(ts, "PORT_SCAN", "10.0.0.5", "10.0.0.10", None, "10.0.0.10", f"s-{idx}"),
                    path=store_path,
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)
        finally:
            stop.set()

    def reader() -> None:
        try:
            while not stop.is_set():
                data = load_events(path=store_path)
                assert isinstance(data, list)
                snapshots_seen.append(len(data))
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    wt = threading.Thread(target=writer)
    rt = threading.Thread(target=reader)
    wt.start()
    rt.start()
    wt.join()
    rt.join()

    assert errors == []
    assert snapshots_seen == sorted(snapshots_seen)
    assert len(load_events(path=store_path)) == 25


def test_malformed_json_is_preserved_and_reported(tmp_path: Path):
    events_path = tmp_path / "events.json"
    incidents_path = tmp_path / "incidents.json"
    raw_bad = '{"not": "a valid list"'

    events_path.write_text(raw_bad, encoding="utf-8")
    incidents_path.write_text(raw_bad, encoding="utf-8")

    with pytest.raises(CorruptedStorageError):
        load_events(path=events_path)
    with pytest.raises(CorruptedStorageError):
        save_event(
            Event(datetime(2026, 7, 1, 10, 0, 0), "PORT_SCAN", "10.0.0.5", "10.0.0.10", None, "10.0.0.10", "r"),
            path=events_path,
        )
    assert events_path.read_text(encoding="utf-8") == raw_bad

    with pytest.raises(CorruptedStorageError):
        load_incidents(path=incidents_path)
    with pytest.raises(CorruptedStorageError):
        add_incident({"id": "inc_1", "chain_id": "recon_only"}, path=incidents_path)
    assert incidents_path.read_text(encoding="utf-8") == raw_bad


def test_atomic_replace_failure_preserves_original_and_cleans_temp_files(tmp_path: Path):
    incidents_path = tmp_path / "incidents.json"
    original = [{"id": "inc_original", "chain_id": "recon_only", "suppressed": False}]
    save_incidents(original, path=incidents_path)

    with patch("engine.json_storage.os.replace", side_effect=OSError("simulated disk error")):
        with pytest.raises(StorageError):
            save_incidents([{"id": "inc_new"}], path=incidents_path)

    # Original file untouched and no stray temp files left behind.
    assert json.loads(incidents_path.read_text(encoding="utf-8")) == original
    assert list(tmp_path.glob("*.tmp")) == []


def test_isolated_storage_paths_and_id_round_trip(tmp_path: Path):
    path_a = tmp_path / "a" / "incidents.json"
    path_b = tmp_path / "b" / "incidents.json"

    inc_a = {"id": "inc_aaa", "chain_id": "recon_only", "source_ip": "10.0.0.1", "start_time": "2026-07-01T10:00:00"}
    inc_b = {"id": "inc_bbb", "chain_id": "recon_only", "source_ip": "10.0.0.2", "start_time": "2026-07-01T10:00:00"}

    assert add_incident(inc_a, path=path_a) is True
    assert add_incident(inc_a, path=path_a) is False
    assert add_incident(inc_b, path=path_b) is True

    assert [i["id"] for i in load_incidents(path=path_a)] == ["inc_aaa"]
    assert [i["id"] for i in load_incidents(path=path_b)] == ["inc_bbb"]
