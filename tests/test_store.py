from datetime import datetime

from parser.event_schema import Event
from parser.event_store import save_event


event = Event(
    timestamp=datetime.now(),
    event_type="SSH_FAILED_LOGIN",
    source_ip="192.168.56.104",
    dest_ip=None,
    user="root",
    host="metasploitable",
    raw="Failed password for root",
)

save_event(event)

print("Event saved.")
