"""Safe path handling: scope roots, workspace boundaries, bounded no-follow reads.

* Imported locations must be repository-relative: no absolute path, no ``..``,
  no drive letter, UNC prefix or control character.
* Managed files live inside the workspace, and no component from the workspace
  root down may be a symlink. Folders *above* the workspace are not checked
  (``/tmp`` itself is a symlink on macOS).
* Explicit inputs may be anywhere, but must be regular, non-symlink files. The
  type and size are checked on the open file, not on the name, and at most the
  limit is read even when the file grows.

Known limit: a hostile process that swaps workspace *directories* while a
command runs is not defended against.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from .errors import OperationalError, PolicyError, UsageError

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
_WINDOWS_ABS = re.compile(r"^(?:[A-Za-z]:|\\\\|//)")
MAX_PATH_CHARS = 512


def canonical_root(path: str | Path) -> Path:
    """Absolute, symlink-resolved directory path; refuses a non-directory."""
    p = Path(path).expanduser()
    try:
        resolved = p.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise UsageError("repository path does not exist or cannot be resolved") from exc
    if not resolved.is_dir():
        raise UsageError("repository path is not a directory")
    return resolved


def assert_managed(root: Path, target: Path) -> Path:
    """Require ``target`` to be ``root`` or below it, with no symlink on the way."""
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise PolicyError("path escapes the workspace boundary") from exc
    if ".." in relative.parts:
        raise PolicyError("path escapes the workspace boundary")
    current = root
    for part in ("", *relative.parts):
        current = current / part if part else current
        if current.is_symlink():
            raise PolicyError("refusing to use a workspace path that passes through a symlink")
    return target


def has_unsafe_characters(name: str) -> bool:
    """Control or bidirectional characters, or bytes that are not UTF-8."""
    if _CONTROL.search(name):
        return True
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def normalize_repo_path(raw: str) -> str:
    """Canonical repository-relative path used for fingerprints and storage."""
    if not isinstance(raw, str) or not raw.strip():
        raise UsageError("location path must be a nonempty string")
    if has_unsafe_characters(raw):
        raise UsageError("location path contains control or invalid characters")
    if _WINDOWS_ABS.match(raw) or raw.startswith(("/", "\\")):
        raise UsageError("location path must be repository-relative (absolute path refused)")
    parts = [part for part in raw.replace("\\", "/").split("/") if part not in ("", ".")]
    if ".." in parts:
        raise UsageError("location path must not contain '..' segments")
    if not parts:
        raise UsageError("location path is empty after normalisation")
    joined = "/".join(parts)
    if len(joined) > MAX_PATH_CHARS:
        raise UsageError(f"location path is longer than {MAX_PATH_CHARS} characters")
    return joined


def open_regular(path: Path) -> int:
    """Open a regular file read-only without following a final symlink."""
    if path.is_symlink():  # also covers platforms without O_NOFOLLOW
        raise PolicyError("refusing to follow a symlink for this input")
    # O_NONBLOCK: opening a FIFO must not hang before its type can be checked.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise UsageError("input file not found") from exc
    except (OSError, ValueError) as exc:
        raise OperationalError("input file cannot be opened") from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise PolicyError("input must be a regular file")
    return fd


def read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Read a whole regular file, or fail when it holds more than ``max_bytes``."""
    fd = open_regular(path)
    chunks: list[bytes] = []
    remaining = max_bytes + 1
    try:
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        raise OperationalError("input file cannot be read") from exc
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise UsageError(f"input is larger than the {max_bytes} byte limit")
    return data


def read_bounded_text(path: Path, max_bytes: int) -> str:
    """Bounded UTF-8 text; binary and undecodable content is refused."""
    data = read_bounded_bytes(path, max_bytes)
    if b"\x00" in data:
        raise UsageError("input is binary (it contains NUL bytes); UTF-8 text is required")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError("input is not valid UTF-8 text") from exc


def looks_binary(sample: bytes) -> bool:
    """Heuristic used by inventory: a NUL byte or a high share of control bytes."""
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    control = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return control / len(sample) > 0.30
