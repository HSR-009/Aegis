from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class Event:
    timestamp: datetime
    event_type: str
    source_ip: Optional[str]
    dest_ip: Optional[str]
    user: Optional[str]
    host: str
    raw: str
    severity: str = "LOW"
    event_id: Optional[str] = None
