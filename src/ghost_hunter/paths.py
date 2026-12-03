"""Safe path handling: canonical scope roots, workspace boundaries, no-follow reads.

Rules enforced here
-------------------
* Imported repository locations must be relative, normalised, without ``..``,
  without control characters, drive letters, UNC prefixes or backslashes.
* Managed writes must resolve inside the workspace and must not traverse a
  symlinked component.
* Reads outside the workspace (an explicit scanner/evidence input) must be a
  regular, non-symlink file and are bounded and validated before use.

Residual limitations (documented, not hidden): checks use the metadata read
just before the operation, so a filesystem that is mutated *at the same moment*
by another process can still win a race. Use ``os.open`` with ``O_NOFOLLOW``
(used here for evidence reads) where the platform supports it.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from .errors import PolicyError, UsageError

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_ABS = re.compile(r"^(?:[A-Za-z]:|\\\\|//)")


def canonical_root(path: str | Path) -> Path:
    """Absolute, symlink-resolved directory path; refuses a non-directory."""
    p = Path(path).expanduser()
    try:
        resolved = p.resolve(strict=True)
    except FileNotFoundError as exc:
        raise UsageError(f"path does not exist: {p.name}") from exc
    except OSError as exc:
        raise UsageError(f"path cannot be resolved: {p.name}") from exc
    if not resolved.is_dir():
        raise UsageError(f"not a directory: {p.name}")
    return resolved


def assert_no_symlink_chain(target: Path, *, must_exist: bool = False) -> None:
    """Refuse a path that runs through a symlink (managed workspace files)."""
    current = target if not must_exist else target
    parts: list[Path] = []
    while True:
        parts.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    for part in reversed(parts):
        if part.is_symlink():
            raise PolicyError(
                "refusing to use a workspace path that passes through a symlink: "
                + part.name
            )
        if not part.exists() and part.suffix:
            continue


def is_regular_file(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def ensure_inside(base: Path, candidate: Path) -> Path:
    """Resolve ``candidate`` and require it to stay inside ``base``."""
    base_r = base.resolve()
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise PolicyError("path cannot be resolved safely") from exc
    if resolved != base_r and not str(resolved).startswith(str(base_r) + os.sep):
        raise PolicyError("path escapes the workspace boundary")
    return resolved


def normalize_repo_path(raw: str) -> str:
    """Canonical repository-relative path used for fingerprints and storage."""
    if not isinstance(raw, str):
        raise UsageError("location path must be a string")
    if not raw.strip():
        raise UsageError("location path must not be empty")
    if _CONTROL.search(raw):
        raise UsageError("location path contains control characters")
    if _WINDOWS_ABS.match(raw):
        raise UsageError("location path must be repository-relative (drive or UNC prefix refused)")
    if "\\" in raw:
        raw = raw.replace("\\", "/")
    if raw.startswith("/"):
        raise UsageError("location path must be repository-relative (absolute path refused)")
    parts: list[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise UsageError("location path must not contain '..' segments")
        parts.append(part)
    if not parts:
        raise UsageError("location path is empty after normalisation")
    joined = "/".join(parts)
    if len(joined) > 512:
        raise UsageError("location path is too long")
    return joined


def read_bounded_bytes(path: Path, max_bytes: int, *, allow_symlink: bool = False) -> bytes:
    """Read at most ``max_bytes`` bytes; fail clearly when the file is larger.

    Files that grow during the read are cut off at ``max_bytes`` and the caller
    is told through :class:`UsageError` so nothing is silently truncated.
    """
    if not allow_symlink and path.is_symlink():
        raise PolicyError("refusing to follow a symlink for this input")
    if path.is_symlink():
        raise PolicyError("refusing to follow a symlink for this input")
    try:
        st = path.stat()
    except FileNotFoundError as exc:
        raise UsageError(f"input file not found: {path.name}") from exc
    except OSError as exc:
        raise UsageError(f"input file cannot be read: {path.name}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise PolicyError("input must be a regular file")
    if st.st_size > max_bytes:
        raise UsageError(f"input is larger than the {max_bytes} byte limit")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PolicyError(f"input file cannot be opened safely: {path.name}") from exc
    try:
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise UsageError(f"input grew past the {max_bytes} byte limit while reading")
    return data


def read_bounded_text(path: Path, max_bytes: int) -> str:
    """Decode bounded UTF-8 input; refuse binary and undecodable content."""
    data = read_bounded_bytes(path, max_bytes)
    if b"\x00" in data:
        raise UsageError("input looks binary (contains NUL bytes); UTF-8 text is required")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError("input is not valid UTF-8 text") from exc


def looks_binary(sample: bytes) -> bool:
    """Heuristic used by inventory: NUL byte or a high share of control bytes."""
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    control = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return control / len(sample) > 0.30
