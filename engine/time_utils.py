"""Minimal timestamp compatibility helpers for Aegis v1.1.

Policy:
- Original recorded timestamp evidence is never overwritten.
- Timezone-aware ISO 8601 timestamps (including trailing `Z` and explicit
  `+HH:MM` / `-HH:MM` offsets) are compared as UTC instants.
- Timezone-naive timestamps are NEVER silently assumed to be UTC. They may be
  interpreted using an explicit caller-supplied `source_timezone` (e.g., an
  IANA timezone name or fixed UTC offset). When no `source_timezone` is
  configured, naive timestamps remain comparable only with other naive
  timestamps; mixing aware and naive timestamps raises
  `TimestampCompatibilityError`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone, tzinfo
import re
from typing import Any, Iterable, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_FIXED_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


class TimestampCompatibilityError(ValueError):
    """Raised when timestamps cannot be compared safely without timezone assumptions."""


def resolve_timezone(name: Optional[str]) -> Optional[tzinfo]:
    """Resolve an optional timezone name (`UTC`, `Z`, `±HH:MM`, or IANA name)."""
    if name is None or not str(name).strip():
        return None
    cleaned = str(name).strip()
    if cleaned.upper() in {"UTC", "Z"}:
        return timezone.utc
    offset_match = _FIXED_OFFSET_RE.match(cleaned)
    if offset_match:
        sign, hours_s, mins_s = offset_match.groups()
        hours, mins = int(hours_s), int(mins_s)
        if hours > 23 or mins > 59:
            raise ValueError(f"Invalid timezone offset: {cleaned!r}")
        delta = timedelta(hours=hours, minutes=mins)
        return timezone(delta if sign == "+" else -delta)
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown timezone: {cleaned!r}") from exc


def parse_timestamp_compat(value: Any) -> datetime:
    """Parse a datetime or ISO 8601 string (including `Z` and offsets), preserving precision."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        return datetime.fromisoformat(cleaned)
    raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")


def to_comparable_timestamp(
    value: Any, source_timezone: Optional[str] = None
) -> datetime:
    """Return a comparison key without altering the original timestamp evidence."""
    dt = parse_timestamp_compat(value)
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc)
    tz = resolve_timezone(source_timezone)
    if tz is not None:
        return dt.replace(tzinfo=tz).astimezone(timezone.utc)
    return dt


def ensure_comparable_timestamps(
    a: datetime, b: datetime, source_timezone: Optional[str] = None
) -> tuple[datetime, datetime]:
    """Return `(cmp_a, cmp_b)` or raise `TimestampCompatibilityError` if incompatible."""
    cmp_a = to_comparable_timestamp(a, source_timezone=source_timezone)
    cmp_b = to_comparable_timestamp(b, source_timezone=source_timezone)
    if (cmp_a.tzinfo is None) != (cmp_b.tzinfo is None):
        raise TimestampCompatibilityError(
            "Cannot compare timezone-aware and naive datetimes; "
            "configure AEGIS_SOURCE_TIMEZONE or normalize timestamps consistently."
        )
    return cmp_a, cmp_b


def resolve_live_reference_time(
    timestamps: Iterable[Any],
    *,
    source_timezone: Optional[str] = None,
) -> datetime:
    """Return a `datetime.now()` compatible with the observed timestamp set."""
    if resolve_timezone(source_timezone) is not None:
        return datetime.now(timezone.utc)
    for raw in timestamps:
        if raw is None:
            continue
        try:
            dt = parse_timestamp_compat(raw)
        except (TypeError, ValueError):
            continue
        if dt.tzinfo is not None:
            return datetime.now(timezone.utc)
    return datetime.now()
