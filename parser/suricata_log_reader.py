from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


class SuricataHandler(FileSystemEventHandler):

    def __init__(self, filepath, on_event):

        self.filepath = filepath
        self.on_event = on_event
        self._pos = 0

    def on_modified(self, event):

        if event.src_path == self.filepath:

            with open(self.filepath, "r") as f:

                f.seek(self._pos)

                new_lines = f.readlines()

                self._pos = f.tell()

            for line in new_lines:

                self.on_event(
                    line.strip()
                )


def start_suricata_reader(filepath, on_event):

    handler = SuricataHandler(
        filepath,
        on_event
    )

    observer = Observer()

    observer.schedule(
        handler,
        path=filepath.rsplit("/", 1)[0],
        recursive=False
    )

    observer.start()

    return observer
