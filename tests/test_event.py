from datetime import datetime
from parser.event_schema import Event


event = Event(
    timestamp=datetime.now(),
    event_type="SSH_SUCCESS_LOGIN",
    source_ip="192.168.56.101",
    dest_ip="192.168.56.102",
    user="msfadmin",
    host="metasploitable",
    raw="Accepted password for msfadmin",
)

print(event)
