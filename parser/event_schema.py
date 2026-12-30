from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional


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
    target_user: Optional[str] = None
    auth_method: Optional[str] = None
    process: Optional[str] = None
    pid: Optional[int] = None
    source_ip_origin: Optional[str] = None
    timestamp_uncertain: bool = False
    metadata: Optional[dict[str, Any]] = None
