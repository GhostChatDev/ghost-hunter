"""Small helpers shared by the modules: time, validation, strict JSON."""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any

from .errors import UsageError
from .redact import clean

#: Length limit for one reason, note or other user-supplied text.
MAX_TEXT_CHARS = 4000


def utc_now() -> str:
    """Current UTC time as ``2026-01-02T03:04:05Z`` (second precision)."""
    return _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(value: Any) -> str:
    """Compact deterministic JSON, used as hash input."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def pretty_json(value: Any) -> str:
    """Stable JSON for state and exports. ASCII only, so no terminal surprises."""
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def required_text(value: str | None, field: str, limit: int = MAX_TEXT_CHARS) -> str:
    """A cleaned, nonempty, bounded string. Too long is an error, not a silent cut."""
    text = clean(value or "").strip()
    if not text:
        raise UsageError(f"{field} must not be empty")
    if len(text) > limit:
        raise UsageError(f"{field} is longer than {limit} characters")
    return text


def int_in_range(value: Any, field: str, low: int, high: int) -> int:
    """Accept a real integer inside [low, high] (bools and floats refused)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise UsageError(f"{field} must be an integer")
    if not low <= value <= high:
        raise UsageError(f"{field} must be between {low} and {high}")
    return value


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise UsageError("JSON has a duplicate key, so its meaning is ambiguous")
    return out


def _no_constants(_name: str) -> Any:
    raise UsageError("JSON contains NaN or Infinity, which is not valid JSON")


def strict_json(text: str) -> Any:
    """Parse JSON; refuses duplicate keys, NaN, and nesting or numbers too large."""
    try:
        return json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constants)
    except json.JSONDecodeError as exc:
        raise UsageError(f"not valid JSON (line {exc.lineno}, column {exc.colno})") from exc
    except RecursionError as exc:
        raise UsageError("JSON is nested too deeply") from exc
    except ValueError as exc:  # an integer with thousands of digits
        raise UsageError("JSON contains a number that is too large") from exc
