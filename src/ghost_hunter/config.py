"""Workspace configuration: one fixed location, validated before any mutation.

Location inside the selected workspace: ``.ghost-hunter/config.json``.

Selection contract (identical for every command):

1. ``--workspace PATH``
2. ``GHOST_HUNTER_WORKSPACE`` when ``--workspace`` is absent
3. ``.ghost-hunter`` in the current working directory

No parent-directory search, no switching workspaces, and no reading of a target
repository's own configuration as trusted product configuration.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import CONFIG_SCHEMA_VERSION, SEVERITIES
from .errors import ConfigError
from .paths import read_bounded_bytes
from .redact import redact

WORKSPACE_DIRNAME = ".ghost-hunter"
CONFIG_FILENAME = "config.json"
STATE_FILENAME = "state.json"
EVIDENCE_DIRNAME = "evidence"
IMPORTS_DIRNAME = "imports"
REPORTS_DIRNAME = "reports"

MAX_CONFIG_BYTES = 64 * 1024
MAX_CONFIG_IGNORE_PATTERNS = 200


def select_workspace(explicit: str | None, env: dict[str, str] | None = None) -> Path:
    """Apply the documented selection contract and return the workspace path."""
    environ = os.environ if env is None else env
    if explicit:
        raw = explicit
    elif environ.get("GHOST_HUNTER_WORKSPACE"):
        raw = environ["GHOST_HUNTER_WORKSPACE"]
    else:
        raw = WORKSPACE_DIRNAME
    return Path(raw).expanduser()


@dataclass
class Config:
    """Validated workspace configuration."""

    schema_version: int = CONFIG_SCHEMA_VERSION
    workspace_name: str = "ghost-hunter"
    actor: str = "reviewer"
    #: Extra site-local ignore patterns (Git-style), never read from the target.
    ignore_patterns: list[str] = field(default_factory=list)
    #: Maximum size for one inspected file (bytes).
    max_file_bytes: int = 1_000_000
    #: Maximum size for one imported scanner report (bytes).
    max_import_bytes: int = 8_000_000
    #: Maximum size for one evidence file (bytes).
    max_evidence_bytes: int = 256_000
    #: Inventory limits.
    max_files: int = 20_000
    max_total_bytes: int = 40_000_000
    max_depth: int = 24
    #: Import limits.
    max_results: int = 5_000
    #: Default severity when a scanner supplies none.
    default_severity: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "workspace_name": self.workspace_name,
            "actor": self.actor,
            "ignore_patterns": list(self.ignore_patterns),
            "max_file_bytes": self.max_file_bytes,
            "max_import_bytes": self.max_import_bytes,
            "max_evidence_bytes": self.max_evidence_bytes,
            "max_files": self.max_files,
            "max_total_bytes": self.max_total_bytes,
            "max_depth": self.max_depth,
            "max_results": self.max_results,
            "default_severity": self.default_severity,
        }


_INT_FIELDS = {
    "max_file_bytes": (1, 64 * 1024 * 1024),
    "max_import_bytes": (1, 128 * 1024 * 1024),
    "max_evidence_bytes": (1, 16 * 1024 * 1024),
    "max_files": (1, 1_000_000),
    "max_total_bytes": (1, 100 * 1024 * 1024 * 1024),
    "max_depth": (1, 128),
    "max_results": (1, 200_000),
}
_STR_FIELDS = {"workspace_name": 64, "actor": 64}


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ConfigError(f"duplicate configuration key: {redact(str(key))[:40]}")
        seen[key] = value
    return seen


def parse_config(data: bytes) -> Config:
    """Parse and validate configuration bytes; never mutate state first."""
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError(f"configuration exceeds {MAX_CONFIG_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("configuration is not valid UTF-8") from exc
    try:
        raw = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"configuration is not valid JSON (line {exc.lineno}, column {exc.colno})"
        ) from exc
    if not isinstance(raw, dict):
        raise ConfigError("configuration must be a JSON object")
    version = raw.get("schema_version")
    if version != CONFIG_SCHEMA_VERSION:
        raise ConfigError(
            f"unsupported configuration schema_version {version!r}; "
            f"this build supports {CONFIG_SCHEMA_VERSION}"
        )
    cfg = Config()
    for name, (low, high) in _INT_FIELDS.items():
        if name in raw:
            value = raw[name]
            if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
                raise ConfigError(f"configuration field {name} must be an integer in {low}..{high}")
            setattr(cfg, name, value)
    for name, limit in _STR_FIELDS.items():
        if name in raw:
            value = raw[name]
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ConfigError(f"configuration field {name} must be a nonempty string")
            setattr(cfg, name, value.strip())
    if "ignore_patterns" in raw:
        patterns = raw["ignore_patterns"]
        if not isinstance(patterns, list) or len(patterns) > MAX_CONFIG_IGNORE_PATTERNS:
            raise ConfigError("configuration field ignore_patterns must be a short list of strings")
        cleaned: list[str] = []
        for item in patterns:
            if not isinstance(item, str) or not item.strip() or len(item) > 256:
                raise ConfigError("each ignore pattern must be a nonempty string under 256 characters")
            if "\x00" in item:
                raise ConfigError("ignore pattern contains a NUL byte")
            cleaned.append(item.strip())
        cfg.ignore_patterns = cleaned
    if "default_severity" in raw:
        value = raw["default_severity"]
        if value not in SEVERITIES:
            raise ConfigError("configuration field default_severity is not a known severity")
        cfg.default_severity = value
    known = {"schema_version", "default_severity", *_INT_FIELDS, *_STR_FIELDS, "ignore_patterns"}
    unknown = sorted(set(raw) - known)
    if unknown:
        raise ConfigError("unknown configuration keys: " + ", ".join(unknown[:10]))
    return cfg


def load_config(workspace: Path) -> Config:
    """Read ``<workspace>/config.json`` (workspace must already exist)."""
    path = workspace / CONFIG_FILENAME
    if not workspace.is_dir():
        raise ConfigError(
            f"workspace not found: {workspace.name} (run 'ghost-hunter init' first)"
        )
    if not path.is_file():
        raise ConfigError("workspace configuration is missing (run 'ghost-hunter init')")
    return parse_config(read_bounded_bytes(path, MAX_CONFIG_BYTES))
