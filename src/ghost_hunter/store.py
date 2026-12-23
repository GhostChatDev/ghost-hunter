"""Workspace storage: one JSON state file, atomic writes, one lock.

Layout made by ``ghost-hunter init``::

    .ghost-hunter/
        .gitignore     "*", so the workspace stays out of Git
        config.json    validated configuration
        state.json     scopes, checks, imports, findings and their history
        evidence/      sanitised evidence text, named by evidence id
        .lock          held only while a command changes the workspace

Every change reads the state, validates, and replaces the file under the lock,
so two commands at once run one after the other and none loses its change. A
command that fails leaves the state as it was. The operating system frees the
lock when a process dies.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import STATE_SCHEMA_VERSION, STATUSES
from .config import CONFIG_FILENAME, EVIDENCE_DIRNAME, STATE_FILENAME, Config, load_config
from .errors import ConfigError, OperationalError, PolicyError, UsageError
from .paths import assert_managed, read_bounded_text
from .util import pretty_json, strict_json, utc_now

MAX_STATE_BYTES = 64 * 1024 * 1024
LOCK_FILENAME = ".lock"
LOCK_TIMEOUT_SECONDS = 10.0


_SCOPE_SHAPE = {"scope_id": str, "imports": list, "checks": dict, "inventory": dict}
_FINDING_SHAPE = {
    "id": str, "fingerprint": str, "scope_id": str, "status": str, "severity": str,
    "locations": list, "notes": list, "evidence": list, "verifications": list, "fixes": list, "history": list,
}  # fmt: skip


def new_state() -> dict[str, Any]:
    now = utc_now()
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "created_at": now,
        "updated_at": now,
        # Grows by one per record. Orders events that share a second.
        "sequence": 0,
        "counters": {},
        "scopes": {},
        "findings": {},
    }


@dataclass
class Workspace:
    root: Path
    config: Config
    state: dict[str, Any]

    def next_sequence(self) -> int:
        self.state["sequence"] += 1
        return self.state["sequence"]

    def next_id(self, prefix: str) -> str:
        counters = self.state["counters"]
        counters[prefix] = counters.get(prefix, 0) + 1
        return f"{prefix}-{counters[prefix]:04d}"

    def scope(self, scope_id: str | None = None) -> dict[str, Any]:
        """The scope to use: the one named, or the only one there is."""
        scopes = self.state["scopes"]
        if scope_id is not None:
            if scope_id not in scopes:
                raise UsageError("unknown scope id (see 'ghost-hunter doctor')")
            return scopes[scope_id]
        if not scopes:
            raise UsageError("no scope yet: run 'ghost-hunter inventory --repo PATH' first")
        if len(scopes) > 1:
            raise UsageError("this workspace has several scopes; name one with --scope SCOPE_ID")
        return next(iter(scopes.values()))

    def finding(self, finding_id: str) -> dict[str, Any]:
        found = self.state["findings"].get(finding_id.strip().upper())
        if found is None:
            raise UsageError("unknown finding id (see 'ghost-hunter findings list')")
        return found

    def evidence_path(self, evidence_id: str) -> Path:
        return assert_managed(self.root, self.root / EVIDENCE_DIRNAME / f"{evidence_id}.txt")


def write_atomic(root: Path, target: Path, text: str) -> None:
    """Write next to the target, then rename over it."""
    assert_managed(root, target)
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=".tmp-")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except OSError as exc:
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
        raise OperationalError("cannot write to the workspace") from exc


def _try_lock(fd: int) -> bool:
    try:
        if os.name == "nt":  # pragma: no cover - not run in CI
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def workspace_lock(root: Path, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    path = assert_managed(root, root / LOCK_FILENAME)
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        raise OperationalError("cannot open the workspace lock") from exc
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(fd):
            if time.monotonic() > deadline:
                raise OperationalError("the workspace is in use by another command; try again")
            time.sleep(0.05)
        yield
    finally:
        os.close(fd)  # also releases the lock


def init_workspace(root: Path) -> bool:
    """Create the workspace. Returns False when a valid one already exists."""
    if root.is_symlink():
        raise PolicyError("the workspace path must not be a symlink")
    if root.exists() and not root.is_dir():
        raise PolicyError("the workspace path exists and is not a folder")
    try:
        if (root / CONFIG_FILENAME).exists():
            open_workspace(root)  # raises when it is damaged; init never repairs or resets
            return False
        if root.is_dir() and any(root.iterdir()):
            raise PolicyError("this folder is not empty and is not a complete workspace; nothing was changed")
        root.mkdir(parents=True, exist_ok=True)
        (root / EVIDENCE_DIRNAME).mkdir()
    except OSError as exc:
        raise OperationalError("cannot create the workspace") from exc
    write_atomic(root, root / ".gitignore", "*\n")
    write_atomic(root, root / STATE_FILENAME, pretty_json(new_state()))
    # Last: a workspace without config.json is not a workspace.
    write_atomic(root, root / CONFIG_FILENAME, pretty_json(Config().to_dict()))
    return True


def _load_state(root: Path) -> dict[str, Any]:
    path = assert_managed(root, root / STATE_FILENAME)
    try:
        state = strict_json(read_bounded_text(path, MAX_STATE_BYTES))
    except UsageError as exc:
        raise ConfigError(f"workspace state: {exc.message}") from exc
    if not isinstance(state, dict):
        raise ConfigError("workspace state must be a JSON object")
    version = state.get("schema_version")
    if isinstance(version, bool) or version != STATE_SCHEMA_VERSION:
        raise ConfigError(f"unsupported state schema_version; this build supports {STATE_SCHEMA_VERSION}")
    shape = {"sequence": int, "counters": dict, "scopes": dict, "findings": dict}
    for key, kind in shape.items():
        if not isinstance(state.get(key), kind):
            raise ConfigError(f"workspace state field {key} is missing or malformed")
    records = [(item, _SCOPE_SHAPE) for item in state["scopes"].values()]
    records += [(item, _FINDING_SHAPE) for item in state["findings"].values()]
    for record, expected in records:
        if not isinstance(record, dict) or any(
            not isinstance(record.get(key), kind) for key, kind in expected.items()
        ):
            raise ConfigError("workspace state holds a malformed scope or finding")
        if "status" in expected and record["status"] not in STATUSES:
            raise ConfigError("workspace state holds a finding with an unknown status")
    return state


def open_workspace(root: Path) -> Workspace:
    """Read an existing workspace. Never creates one."""
    config = load_config(root)
    return Workspace(root=root, config=config, state=_load_state(root))


@contextlib.contextmanager
def change_workspace(root: Path) -> Iterator[Workspace]:
    """Open under the lock and save on success; an error saves nothing."""
    load_config(root)  # a clear error before a lock file is made anywhere
    with workspace_lock(root):
        workspace = open_workspace(root)
        yield workspace
        workspace.state["updated_at"] = utc_now()
        text = pretty_json(workspace.state)
        if len(text) > MAX_STATE_BYTES:
            raise OperationalError("the workspace is full; start a new one for further work")
        write_atomic(root, root / STATE_FILENAME, text)
