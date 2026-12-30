"""Cross-platform watchdog reader for Suricata fast.log."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


class SuricataHandler(FileSystemEventHandler):
    def __init__(
        self,
        filepath: str | Path,
        on_event: Callable[[str], None],
        *,
        start_at_end: bool = False,
    ):
        self.filepath = Path(filepath).resolve()
        self.on_event = on_event
        if start_at_end and self.filepath.exists():
            self._pos = self.filepath.stat().st_size
        else:
            self._pos = 0

    def on_modified(self, event) -> None:
        if getattr(event, "is_directory", False):
            return
        try:
            event_path = Path(event.src_path).resolve()
        except OSError:
            return
        if event_path != self.filepath or not self.filepath.exists():
            return

        try:
            size = self.filepath.stat().st_size
            if size < self._pos:
                self._pos = 0
            with self.filepath.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(self._pos)
                new_lines = f.readlines()
                self._pos = f.tell()
        except OSError:
            return

        for line in new_lines:
            stripped = line.strip()
            if stripped:
                self.on_event(stripped)


def start_suricata_reader(
    filepath: str | Path,
    on_event: Callable[[str], None],
    *,
    start_at_end: bool = False,
):
    resolved = Path(filepath).resolve()
    handler = SuricataHandler(resolved, on_event, start_at_end=start_at_end)
    observer = Observer()
    observer.schedule(handler, path=str(resolved.parent), recursive=False)
    observer.start()
    return observer
