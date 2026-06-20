from parser.remote_log_reader import stream_logs
from parser.auth_parser import parse_auth_line
from parser.event_store import save_event
from parser.session_tracker import SessionTracker

HOST = "192.168.56.105"

tracker = SessionTracker()

for line in stream_logs(HOST):

    event = parse_auth_line(line)

    if event:

        tracker.update(event)

        event = tracker.enrich(event)

        save_event(event)

        print(event)
