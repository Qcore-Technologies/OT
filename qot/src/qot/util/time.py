"""Time utilities for QOT."""

import time
from datetime import datetime, timezone


def current_timestamp() -> float:
    """Return current Unix timestamp with microsecond precision."""
    return time.time()


def timestamp_to_iso(ts: float) -> str:
    """Convert Unix timestamp to ISO 8601 string."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def timestamp_to_zeek_format(ts: float) -> str:
    """Convert Unix timestamp to Zeek-style format (seconds.microseconds)."""
    return f"{ts:.6f}"


def iso_to_timestamp(iso_str: str) -> float:
    """Convert ISO 8601 string to Unix timestamp."""
    dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    return dt.timestamp()
