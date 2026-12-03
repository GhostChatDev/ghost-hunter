"""Small helpers shared by the modules: time, bounds, canonical JSON."""

from __future__ import annotations

import datetime as _dt
import json
import re
from typing import Any

from .errors import UsageError

#: Field length budget applied to every imported or user-supplied string.
MAX_TEXT_CHARS = 4000

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def utc_now() -> str:
    """Current UTC time as ``2026-01-02T03:04:05Z`` (second precision)."""
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(value: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8 friendly."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def bounded_text(value: str, limit: int = MAX_TEXT_CHARS) -> str:
    """Trim to ``limit`` characters, marking the cut explicitly."""
    if len(value) <= limit:
        return value
    return value[:limit] + "...[truncated]"


def require_text(value: Any, field: str, limit: int = MAX_TEXT_CHARS) -> str:
    """Validate a nonempty string field and bound its length."""
    if not isinstance(value, str):
        raise UsageError(f"{field} must be a string")
    text = value.strip()
    if not text:
        raise UsageError(f"{field} must not be empty")
    return bounded_text(text, limit)


def strip_control(text: str) -> str:
    """Remove terminal control characters so output cannot be rewritten."""
    return _CONTROL.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def int_in_range(value: Any, field: str, low: int, high: int) -> int:
    """Accept a real integer inside [low, high] (bools and floats refused)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise UsageError(f"{field} must be an integer")
    if value < low or value > high:
        raise UsageError(f"{field} must be between {low} and {high}")
    return value
