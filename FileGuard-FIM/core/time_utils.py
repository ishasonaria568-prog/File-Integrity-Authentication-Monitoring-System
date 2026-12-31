"""UTC storage and Indian Standard Time (IST / Asia/Kolkata) formatting utilities."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

IST_TIMEZONE_NAME = "Asia/Kolkata"
IST_DISPLAY_FORMAT = "%d-%m-%Y %H:%M:%S IST"

try:
    IST: tzinfo = ZoneInfo(IST_TIMEZONE_NAME)
except ZoneInfoNotFoundError:
    # India does not observe Daylight Saving Time; fixed UTC+05:30 fallback for minimal environments.
    IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def parse_to_utc(value: object) -> datetime | None:
    """
    Parse a datetime object or ISO-8601 timestamp string into a timezone-aware UTC datetime.
    - Aware timestamps with any offset (including +05:30, -05:00, Z) are converted to UTC without double-shifting.
    - Naive timestamps are assumed to be UTC (the canonical database storage timezone).
    Returns None if value is empty or unparseable.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_ist(value: object) -> datetime | None:
    """Convert a UTC or timezone-aware timestamp to Indian Standard Time (Asia/Kolkata)."""
    utc_dt = parse_to_utc(value)
    if utc_dt is None:
        return None
    return utc_dt.astimezone(IST)


def format_ist(value: object) -> str:
    """
    Format any timestamp as 'DD-MM-YYYY HH:MM:SS IST' (24-hour clock) in Asia/Kolkata.
    Never adds +05:30 twice, works regardless of OS timezone, and requires zero JavaScript.
    """
    if value is None or str(value).strip() == "":
        return "—"
    ist_dt = to_ist(value)
    if ist_dt is None:
        return str(value)
    return ist_dt.strftime(IST_DISPLAY_FORMAT)
