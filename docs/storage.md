# Aegis JSON Storage Reliability (v1.1)

Aegis retains JSON storage (`data/events.json`, `data/incidents.json`) for v1.1.
All reads and writes route through `engine/json_storage.py`.

## Guarantees

- **In-process thread synchronization:** Every resolved storage file path shares a
  single `threading.RLock`. `transact_json_list()` holds that lock across the entire
  read-modify-write cycle so concurrent collector and engine threads cannot lose
  updates or interleave writes.
- **Atomic file replacement:** Updates write UTF-8 JSON to a temporary file created
  in the same directory as the target, flush and `fsync()`, close the handle (for
  Windows compatibility), and swap it into place with `os.replace()`.
- **Temp-file cleanup:** On serialization, I/O, or replacement failure, the temporary
  file is removed in a `finally` block and the existing target file remains intact.
- **No silent data loss:** Malformed JSON or non-list JSON raises
  `CorruptedStorageError` instead of returning `[]` or overwriting existing records.
  The Flask API maps `StorageError` to HTTP `503` (`storage_unavailable`).
- **Configurable paths:** `load_events`, `save_event`, `load_incidents`,
  `save_incidents`, `add_incident`, and `reconcile_and_persist_incidents` accept
  explicit path arguments for isolated testing and offline modes.
- **Event preservation:** Existing `event_id` and `id` fields are preserved across
  reloads; identical independent events are never deduplicated by timestamp or raw
  message alone.

## Known Limitations

- **Single-process locking only:** Synchronization uses `threading.RLock` inside one
  Python process. Running multiple separate Aegis processes against the same JSON
  files is **not** locked or supported in v1.1.
- **Full-file rewrite:** Each mutating transaction rewrites the JSON file. Unbounded
  growth and multi-process durability require SQLite (deferred to v2.0).
- **No collector checkpoints:** Live collectors start at the end of their log
  files (`start_at_end=True` for `fast.log`, `tail -n 0 -F` for remote
  `auth.log`) without persistent ingestion offsets. Lines already present on
  start are not automatically replayed, and events generated while Aegis is
  stopped or disconnected can be missed; durable checkpoints and recovery remain
  future work (v2.0).
