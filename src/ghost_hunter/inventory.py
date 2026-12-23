"""Inventory a local repository without executing any of its code.

It walks the scope (never following symlinks), applies ignore rules, and records
metadata: paths of manifests and CI files, counts, languages, and *why* content
was skipped. It opens a file only to read a 1 KiB sample (is it binary?) or a
``.gitignore``. It never prints or stores file contents.

Inventory is a record of what was looked at. It is not a vulnerability detector.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

from .config import Config
from .errors import GhostHunterError
from .fingerprint import scope_id_for
from .gitmeta import read_revision
from .ignore import CONFIG_PREFIXES, DEFAULT_EXCLUDED_DIRS, MANIFEST_NAMES, IgnoreMatcher
from .paths import (
    canonical_root,
    has_unsafe_characters,
    looks_binary,
    open_regular,
    read_bounded_bytes,
)
from .redact import clean_line
from .util import utc_now

SAMPLE_BYTES = 1024
MAX_IGNORE_FILE_BYTES = 64 * 1024
#: Lists in the result are bounded; the counts always cover everything seen.
MAX_LISTED = 200

_LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".c": "C",
    ".h": "C/C++ header",
    ".cc": "C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".m": "Objective-C",
    ".scala": "Scala",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".tf": "HCL",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".ini": "INI",
    ".cfg": "INI",
    ".md": "Markdown",
    ".rst": "reStructuredText",
    ".lock": "Lockfile",
    ".gradle": "Gradle",
    ".dockerfile": "Dockerfile",
}

_SENSITIVE_NAME = re.compile(
    r"(?i)(?:^\.env(?:\.|$)|\.pem$|\.key$|\.p12$|\.pfx$|\.jks$|^id_(?:rsa|dsa|ecdsa|ed25519)$|"
    r"^\.npmrc$|^\.pypirc$|^\.netrc$|^credentials(?:\.|$)|^secrets?\.(?:json|ya?ml|toml|env)$)"
)


def _language_for(name: str) -> str:
    lower = name.lower()
    if lower in ("dockerfile", "containerfile"):
        return "Dockerfile"
    return _LANGUAGE_BY_SUFFIX.get(os.path.splitext(lower)[1], "Other")


def _sample(path: Path) -> bytes:
    fd = open_regular(path)
    try:
        return os.read(fd, SAMPLE_BYTES)
    finally:
        os.close(fd)


class _Walk:
    """Counters and bounded lists for one inventory run."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.matcher = IgnoreMatcher()
        self.files = 0
        self.directories = 0
        self.total_bytes = 0
        self.languages: dict[str, int] = {}
        self.lists: dict[str, list[str]] = {"manifests": [], "configs": [], "sensitive_names": []}
        self.skip_counts: dict[str, int] = {}
        self.skipped: list[dict[str, str]] = []
        self.stopped: str | None = None

    def skip(self, rel: str, reason: str) -> None:
        self.skip_counts[reason] = self.skip_counts.get(reason, 0) + 1
        if len(self.skipped) < MAX_LISTED:
            self.skipped.append({"path": clean_line(rel, 300), "reason": reason})

    def note(self, key: str, rel: str) -> None:
        self.lists[key].append(clean_line(rel, 300))

    def file(self, path: Path, name: str, rel: str, size: int) -> None:
        # Named before any skip: an oversized or binary key file still matters.
        if _SENSITIVE_NAME.search(name):
            self.note("sensitive_names", rel)
        if size > self.config.max_file_bytes:
            return self.skip(rel, "oversized_file")
        if self.total_bytes + size > self.config.max_total_bytes:
            return self.skip(rel, "byte_budget_limit")
        try:
            binary = looks_binary(_sample(path))
        except (GhostHunterError, OSError):
            return self.skip(rel, "unreadable")
        if binary:
            return self.skip(rel, "binary_file")
        self.files += 1
        self.total_bytes += size
        language = _language_for(name)
        self.languages[language] = self.languages.get(language, 0) + 1
        if name in MANIFEST_NAMES:
            self.note("manifests", rel)
        if rel.startswith(CONFIG_PREFIXES):
            self.note("configs", rel)
        return None

    def load_ignore(self, directory: Path, rel_dir: str) -> None:
        path = directory / ".gitignore"
        if not path.exists() or path.is_symlink():
            return
        try:
            text = read_bounded_bytes(path, MAX_IGNORE_FILE_BYTES).decode("utf-8", "replace")
        except GhostHunterError:
            return self.skip(f"{rel_dir}/.gitignore" if rel_dir else ".gitignore", "unreadable")
        self.matcher.add(text, rel_dir, "gitignore")
        return None

    def run(self, root: Path, workspace: Path | None) -> None:
        self.matcher.add("\n".join(self.config.ignore_patterns), "", "config")
        # Every entry counts here, so a folder of a million symlinks also stops.
        budget = self.config.max_files * 4
        stack: list[tuple[Path, str, int]] = [(root, "", 0)]
        while stack:
            directory, rel_dir, depth = stack.pop()
            entries = []
            try:
                with os.scandir(directory) as iterator:
                    for entry in iterator:
                        budget -= 1
                        if budget < 0:
                            self.stopped = "traversal limit reached"
                            return
                        entries.append(entry)
            except OSError:
                self.skip(rel_dir or ".", "unreadable")
                continue
            entries.sort(key=lambda item: item.name)
            self.directories += 1
            self.load_ignore(directory, rel_dir)
            children: list[tuple[Path, str, int]] = []
            for entry in entries:
                rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                path = Path(entry.path)
                if has_unsafe_characters(entry.name):
                    self.skip(rel, "unsafe_name")
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    self.skip(rel, "unreadable")
                    continue
                if stat.S_ISLNK(info.st_mode):
                    self.skip(rel, "symlink")
                    continue
                is_dir = stat.S_ISDIR(info.st_mode)
                if entry.name == ".git":
                    self.skip(rel, "git_metadata")
                    continue
                if is_dir and workspace is not None and path == workspace:
                    self.skip(rel, "ghost_hunter_workspace")
                    continue
                if is_dir and entry.name in DEFAULT_EXCLUDED_DIRS:
                    self.skip(rel, "dependency_or_build_folder")
                    continue
                source = self.matcher.deciding_source(rel, is_dir)
                if source is not None:
                    self.skip(rel, f"ignored_by_{source}")
                    continue
                if is_dir:
                    if depth + 1 > self.config.max_depth:
                        self.skip(rel, "depth_limit")
                    else:
                        children.append((path, rel, depth + 1))
                    continue
                if not stat.S_ISREG(info.st_mode):
                    self.skip(rel, "special_file")
                    continue
                if self.files >= self.config.max_files:
                    self.stopped = "file-count limit reached"
                    return
                self.file(path, entry.name, rel, info.st_size)
            stack.extend(reversed(children))


#: Skips that mean "we wanted to look and could not", unlike an ignore rule.
COVERAGE_GAPS = frozenset(
    {"oversized_file", "byte_budget_limit", "depth_limit", "unreadable", "unsafe_name"}
)


def take_inventory(repo: str | Path, config: Config, workspace: Path | None = None) -> dict[str, Any]:
    """Walk ``repo`` and return a JSON-ready record of metadata only."""
    root = canonical_root(repo)
    revision, note = read_revision(root)
    walk = _Walk(config)
    walk.run(root, workspace.resolve() if workspace is not None else None)
    lists = {key: sorted(values) for key, values in walk.lists.items()}
    gaps = sorted(reason for reason in walk.skip_counts if reason in COVERAGE_GAPS)
    return {
        "scope_id": scope_id_for(str(root)),
        "root": clean_line(str(root), 1000),
        "inventoried_at": utc_now(),
        "revision": revision,
        "revision_note": note,
        "files": walk.files,
        "directories": walk.directories,
        "bytes": walk.total_bytes,
        "languages": dict(sorted(walk.languages.items())),
        **{key: values[:MAX_LISTED] for key, values in lists.items()},
        "listed_totals": {key: len(values) for key, values in lists.items()},
        "skip_counts": dict(sorted(walk.skip_counts.items())),
        "skipped": walk.skipped,
        "skipped_not_listed": sum(walk.skip_counts.values()) - len(walk.skipped),
        "unusable_ignore_patterns": walk.matcher.unusable,
        "stopped_early": walk.stopped,
        "coverage_gaps": gaps,
    }
