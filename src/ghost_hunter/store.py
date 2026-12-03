"""Workspace state persistence: atomic JSON writes, one lock, bounded reads.

Layout created by ``ghost-hunter init``::

    .ghost-hunter/
        config.json          validated workspace configuration
        state.json           scopes, findings, checks, audit history
        evidence/            reviewer-supplied evidence (redacted on import)
        imports/             copies of imported scanner reports (redacted)
        reports/             generated Markdown/JSON reports
        .lock                short-lived write lock
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from . import STATE_SCHEMA_VERSION
from .config import (
    CONFIG_FILENAME,
    EVIDENCE_DIRNAME,
    IMPORTS_DIRNAME,
    REPORTS_DIRNAME,
    STATE_FILENAME,
    WORKSPACE_DIRNAME,
    Config,
)
from .errors import ConfigError, OperationalError, PolicyError
from .paths import assert_no_symlink_chain, read_bounded_bytes
from .util import canonical_json, utc_now

MAX_STATE_BYTES = 32 * 1024 * 1024
LOCK_TIMEOUT_SECONDS = 10.0
LOCK_STALE_SECONDS = 120.0


def new_state(config: Config) -> dict[str, Any]:
    """The empty, versioned state document."""
    now = utc_now()
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "workspace_name": config.workspace_name,
        "created_at": now,
        "updated_at": now,
        "state_revision": 0,
        "scopes": {},
        "checks": {},
        "findings": {},
        "audit": [],
    }


@dataclass
class Workspace:
    """A resolved workspace with its configuration and mutable state."""

    root: Path
    config: Config
    state: dict[str, Any]

    @property
    def state_path(self) -> Path:
        return self.root / STATE_FILENAME

    @property
    def evidence_dir(self) -> Path:
        return self.root / EVIDENCE_DIRNAME

    @property
    def imports_dir(self) -> Path:
        return self.root / IMPORTS_DIRNAME

    @property
    def reports_dir(self) -> Path:
        return self.root / REPORTS_DIRNAME

    # -- persistence ------------------------------------------------------
    def save(self) -> None:
        """Atomically persist the state document."""
        self.state["updated_at"] = utc_now()
        self.state["state_revision"] = int(self.state.get("state_revision", 0)) + 1
        _atomic_write_text(self.state_path, canonical_json_pretty(self.state))

    def record_audit(self, event: str, detail: dict[str, Any]) -> None:
        entry = {"at": utc_now(), "event": event}
        entry.update(detail)
        self.state.setdefault("audit", []).append(entry)

    def set_check(self, name: str, state: str, detail: str, scope_id: str | None = None) -> None:
        self.state.setdefault("checks", {})[name] = {
            "name": name,
            "state": state,
            "detail": detail,
            "scope_id": scope_id,
            "at": utc_now(),
        }

    def managed_path(self, *parts: str) -> Path:
        """A path inside the workspace, refusing symlinked components."""
        target = self.root.joinpath(*parts)
        assert_no_symlink_chain(target.parent)
        try:
            resolved = target.resolve()
        except OSError as exc:  # pragma: no cover - depends on the filesystem
            raise PolicyError("workspace path cannot be resolved") from exc
        root = self.root.resolve()
        if resolved != root and root not in resolved.parents:
            raise PolicyError("workspace path escapes the workspace boundary")
        return target


def canonical_json_pretty(value: Any) -> str:
    """Stable, human-diffable JSON for state and exports (sorted keys)."""
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise OperationalError(f"cannot write {path.name} in the workspace") from exc


@contextlib.contextmanager
def workspace_lock(root: Path) -> Iterator[None]:
    """Exclusive short-lived lock; stale locks from crashed runs are reclaimed."""
    lock_path = root / ".lock"
    deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
    handle: int | None = None
    while handle is None:
        try:
            handle = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
            except OSError:
                age = 0.0
            if age > LOCK_STALE_SECONDS:
                with contextlib.suppress(OSError):
                    lock_path.unlink()
                continue
            if time.monotonic() > deadline:
                raise OperationalError(
                    "workspace is locked by another Ghost Hunter process; retry shortly"
                )
            time.sleep(0.05)
        except OSError as exc:
            raise OperationalError("cannot create the workspace lock") from exc
    try:
        os.write(handle, f"pid={os.getpid()}\n".encode())
        yield
    finally:
        with contextlib.suppress(OSError):
            os.close(handle)
        with contextlib.suppress(OSError):
            lock_path.unlink()


def init_workspace(root: Path, config: Config) -> Workspace:
    """Create or validate the workspace directory tree and its files."""
    if root.exists() and not root.is_dir():
        raise PolicyError(f"workspace path exists and is not a directory: {root.name}")
    if root.is_symlink():
        raise PolicyError("workspace path must not be a symlink")
    try:
        root.mkdir(parents=True, exist_ok=True)
        for sub in (EVIDENCE_DIRNAME, IMPORTS_DIRNAME, REPORTS_DIRNAME):
            (root / sub).mkdir(exist_ok=True)
    except OSError as exc:
        raise OperationalError("cannot create the workspace directory") from exc
    config_path = root / CONFIG_FILENAME
    if config_path.exists():
        from .config import load_config

        existing = load_config(root)
        config = existing
    else:
        _atomic_write_text(config_path, canonical_json_pretty(config.to_dict()))
    state_path = root / STATE_FILENAME
    if state_path.exists():
        state = _read_state(state_path)
        if state.get("workspace_name") != config.workspace_name:
            state["workspace_name"] = config.workspace_name
    else:
        state = new_state(config)
    return Workspace(root=root, config=config, state=state)


def _read_state(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(read_bounded_text_bytes(path, MAX_STATE_BYTES))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"workspace state is not valid JSON (line {exc.lineno})") from exc
    if not isinstance(raw, dict):
        raise ConfigError("workspace state must be a JSON object")
    if raw.get("schema_version") != STATE_SCHEMA_VERSION:
        raise ConfigError(
            f"unsupported state schema_version {raw.get('schema_version')!r}; "
            f"this build supports {STATE_SCHEMA_VERSION}"
        )
    for key, default in (("findings", {}), ("scopes", {}), ("checks", {}), ("audit", [])):
        if key not in raw or not isinstance(raw[key], type(default)):
            raise ConfigError(f"workspace state field {key} is missing or malformed")
    return raw


def read_bounded_text_bytes(path: Path, max_bytes: int) -> str:
    data = read_bounded_bytes(path, max_bytes)
    if b"\x00" in data:
        raise ConfigError("workspace state is binary, not JSON")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("workspace state is not valid UTF-8") from exc


def open_workspace(root: Path) -> Workspace:
    """Open an existing workspace (``init`` must have run first)."""
    if not root.is_dir():
        raise ConfigError(
            f"workspace '{WORKSPACE_DIRNAME}' not found (run 'ghost-hunter init' first)"
        )
    from .config import load_config

    config = load_config(root)
    state = _read_state(root / STATE_FILENAME)
    return Workspace(root=root, config=config, state=state)
