"""Thread-safe JSON storage helpers with atomic file replacement.

Scope note: synchronization uses in-process per-path threading.RLock objects.
This protects concurrent threads inside one Aegis process and does NOT provide
cross-process file locking.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, Callable, Tuple, TypeVar

T = TypeVar("T")

_REGISTRY_LOCK = threading.Lock()
_FILE_LOCKS: dict[Path, threading.RLock] = {}


class StorageError(RuntimeError):
    """Base error raised for JSON storage failures."""


class CorruptedStorageError(StorageError):
    """Raised when an existing JSON storage file cannot be decoded as a list."""


def _resolve_path(path: str | os.PathLike[str]) -> Path:
    return Path(path).resolve()


def get_file_lock(path: str | os.PathLike[str]) -> threading.RLock:
    """Return the shared in-process RLock for a normalized file path."""
    resolved = _resolve_path(path)
    with _REGISTRY_LOCK:
        lock = _FILE_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _FILE_LOCKS[resolved] = lock
        return lock


def _read_json_list_unlocked(resolved: Path) -> list[Any]:
    if not resolved.exists():
        return []

    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise StorageError(f"Failed to read storage file {resolved}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise CorruptedStorageError(
            f"Malformed JSON in storage file {resolved}: {exc}"
        ) from exc

    if not isinstance(data, list):
        raise CorruptedStorageError(
            f"Expected JSON list in storage file {resolved}, got {type(data).__name__}"
        )

    return data


def _write_json_atomic_unlocked(resolved: Path, data: Any, *, indent: int = 2) -> None:
    try:
        resolved.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StorageError(
            f"Failed to create storage directory {resolved.parent}: {exc}"
        ) from exc

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(resolved.parent),
            prefix=f".{resolved.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            json.dump(data, tmp_file, indent=indent)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.replace(str(tmp_path), str(resolved))
        tmp_path = None
    except StorageError:
        raise
    except Exception as exc:
        raise StorageError(
            f"Failed to atomically write storage file {resolved}: {exc}"
        ) from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def read_json_list(path: str | os.PathLike[str]) -> list[Any]:
    """Read a consistent snapshot of a JSON list file under the shared lock."""
    resolved = _resolve_path(path)
    lock = get_file_lock(resolved)
    with lock:
        return _read_json_list_unlocked(resolved)


def write_json_atomic(
    path: str | os.PathLike[str], data: Any, *, indent: int = 2
) -> None:
    """Atomically replace a JSON file under the shared lock."""
    resolved = _resolve_path(path)
    lock = get_file_lock(resolved)
    with lock:
        _write_json_atomic_unlocked(resolved, data, indent=indent)


def transact_json_list(
    path: str | os.PathLike[str],
    mutator: Callable[[list[Any]], Tuple[list[Any], T, bool]],
    *,
    indent: int = 2,
) -> T:
    """Execute a read-modify-write transaction atomically under one lock acquisition.

    `mutator` receives the current list snapshot and must return
    `(updated_list, result, should_write)`. When `should_write` is True,
    `updated_list` is written atomically via temp file + `os.replace`.
    """
    resolved = _resolve_path(path)
    lock = get_file_lock(resolved)
    with lock:
        current = _read_json_list_unlocked(resolved)
        updated, result, should_write = mutator(current)
        if should_write:
            _write_json_atomic_unlocked(resolved, updated, indent=indent)
        return result
