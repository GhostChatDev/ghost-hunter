"""Read the current Git revision from plain metadata files, never through Git.

Running ``git`` in an untrusted repository can start hooks, filters and helpers
from its config. This reads only ``.git/HEAD``, one loose ref and
``.git/packed-refs``, each bounded and never through a symlink. A worktree or
submodule (``.git`` is a file pointing elsewhere) is reported as unavailable.
"""

from __future__ import annotations

import re
from pathlib import Path

from .errors import GhostHunterError
from .paths import assert_managed, read_bounded_text

_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_REF = re.compile(r"^refs/[A-Za-z0-9._/+@#=-]{1,200}$")
MAX_REF_BYTES = 4096
MAX_PACKED_BYTES = 8 * 1024 * 1024


def read_revision(root: Path) -> tuple[str | None, str]:
    """``(revision, note)``; revision is None when it can't be read safely."""
    git = root / ".git"
    if git.is_symlink():
        return None, "unavailable: .git is a symlink"
    if git.is_file():
        return None, "unavailable: .git points outside this folder (worktree or submodule)"
    if not git.is_dir():
        return None, "unavailable: not a Git repository root"
    try:
        head = read_bounded_text(assert_managed(git, git / "HEAD"), MAX_REF_BYTES).strip()
        if _SHA.match(head):
            return head, "read from .git/HEAD (detached)"
        ref = head[5:].strip() if head.startswith("ref: ") else ""
        if not _REF.match(ref) or ".." in ref:
            return None, "unavailable: .git/HEAD has an unsupported format"
        loose = assert_managed(git, git / ref)
        if loose.is_file():
            value = read_bounded_text(loose, MAX_REF_BYTES).strip()
            if _SHA.match(value):
                return value, "read from the current branch in .git"
            return None, "unavailable: the branch file has an unsupported format"
        packed = assert_managed(git, git / "packed-refs")
        if packed.is_file():
            for line in read_bounded_text(packed, MAX_PACKED_BYTES).splitlines():
                sha, _, name = line.partition(" ")
                if name == ref and _SHA.match(sha):
                    return sha, "read from .git/packed-refs"
    except (GhostHunterError, OSError):
        return None, "unavailable: Git metadata could not be read safely"
    return None, "unavailable: the current branch has no commit recorded"
