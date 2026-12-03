"""Inventory a local repository without executing any of its code.

What inventory does: walks the scope with ``os.scandir`` (never following
symlinks), applies Git-style ignore rules, collects file metadata (paths, sizes,
language guess, manifests, CI/config files), and records *why* content was
skipped. It reads at most a small sample of each file to decide whether the file
is binary.

What inventory never does: import the target's modules, run its hooks,
installers, build scripts or tests, resolve network references, print or store
file contents, or extract secrets. Secret-looking *file names* are only ever
reported after redaction.

Findings are **not** produced here: inventory is context for human review and a
checked "what did we actually look at" record for reports.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .config import Config
from .fingerprint import scope_id_for
from .ignore import (
    CONFIG_PREFIXES,
    MANIFEST_NAMES,
    IgnoreMatcher,
    parse_ignore_lines,
    path_is_excluded_dir,
)
from .paths import canonical_root, looks_binary, normalize_repo_path
from .util import utc_now

SAMPLE_BYTES = 1024
MAX_IGNORE_FILE_BYTES = 64 * 1024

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
    r"(?i)(?:\.env(?:\.|$)|\.pem$|\.key$|\.p12$|\.pfx$|\.jks$|id_rsa|id_ed25519|"
    r"\.npmrc$|\.pypirc$|\.netrc$|credentials|secrets?\.(?:json|ya?ml|toml|env))"
)

SKIP_REASONS = (
    "ignored_by_gitignore",
    "ignored_by_config",
    "excluded_dependency_dir",
    "symlink_skipped",
    "binary_file",
    "oversized_file",
    "special_file",
    "depth_limit",
    "file_count_limit",
    "byte_budget_limit",
    "unreadable",
)


@dataclass
class SkippedItem:
    path: str
    reason: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        out = {"path": self.path, "reason": self.reason}
        if self.detail:
            out["detail"] = self.detail
        return out


@dataclass
class InventoryResult:
    scope_root: str
    scope_id: str
    generated_at: str = field(default_factory=utc_now)
    revision: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    languages: dict[str, int] = field(default_factory=dict)
    manifests: list[str] = field(default_factory=list)
    configs: list[str] = field(default_factory=list)
    sensitive_like_names: list[str] = field(default_factory=list)
    directories: int = 0
    total_bytes: int = 0
    skipped: list[SkippedItem] = field(default_factory=list)
    ignored_rule_sources: list[str] = field(default_factory=list)
    limits: dict[str, int] = field(default_factory=dict)

    def skip_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for item in self.skipped:
            out[item.reason] = out.get(item.reason, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope_root": self.scope_root,
            "scope_id": self.scope_id,
            "revision": self.revision,
            "revision_source": "not inspected (v0.1 does not run git)" if not self.revision else "workspace state",
            "generated_at": self.generated_at,
            "counts": dict(sorted(self.counts.items())),
            "languages": dict(sorted(self.languages.items())),
            "directories": self.directories,
            "total_bytes": self.total_bytes,
            "manifests": list(self.manifests),
            "configs": list(self.configs),
            "sensitive_like_names": list(self.sensitive_like_names),
            "ignored_rule_sources": list(self.ignored_rule_sources),
            "limits": dict(self.limits),
            "skipped": [s.to_dict() for s in self.skipped],
            "skipped_summary": dict(sorted(self.skip_counts().items())),
            "limitations": [
                "No repository code was executed.",
                "No file contents are printed or stored by inventory.",
                "Binary detection uses a 1 KiB sample; a text file with unusual bytes can be misclassified.",
                "Git ignores global excludesFile and .git/info/exclude.",
                "Ignored directories are pruned, so a negated rule cannot re-include files inside them.",
            ],
        }


def _language_for(name: str) -> str:
    lower = name.lower()
    if lower in ("dockerfile", "containerfile"):
        return "Dockerfile"
    suffix = os.path.splitext(lower)[1]
    return _LANGUAGE_BY_SUFFIX.get(suffix, "Other")


def _read_ignore_file(path: Path) -> str | None:
    try:
        st = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_IGNORE_FILE_BYTES:
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def _is_sample_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            sample = handle.read(SAMPLE_BYTES)
    except OSError:
        return False
    return looks_binary(sample)


def walk_inventory(
    repo: str | Path,
    config: Config,
    *,
    revision: str | None = None,
    now: str | None = None,
) -> InventoryResult:
    """Walk ``repo`` and return metadata only. Raises on an unusable root."""
    root = canonical_root(repo)
    scope_root = str(root)
    scope_id = scope_id_for(scope_root)
    result = InventoryResult(
        scope_root=scope_root,
        scope_id=scope_id,
        revision=revision,
        generated_at=now or utc_now(),
        limits={
            "max_file_bytes": config.max_file_bytes,
            "max_files": config.max_files,
            "max_total_bytes": config.max_total_bytes,
            "max_depth": config.max_depth,
        },
    )

    matcher = IgnoreMatcher()
    for index, pattern in enumerate(config.ignore_patterns):
        matcher.extend(parse_ignore_lines(pattern, "", f"config:{index}"))
    root_gitignore = root / ".gitignore"
    text = _read_ignore_file(root_gitignore)
    if text is not None:
        matcher.add_file(text, "", ".gitignore")
        result.ignored_rule_sources.append(".gitignore")

    stack: list[tuple[Path, str, int]] = [(root, "", 0)]
    files_seen = 0
    while stack:
        directory, rel_dir, depth = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            result.skipped.append(SkippedItem(rel_dir or ".", "unreadable"))
            continue
        if depth > 0:
            result.directories += 1
        if depth >= config.max_depth:
            for entry in entries:
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    is_dir = False
                if is_dir:
                    rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                    result.skipped.append(SkippedItem(rel, "depth_limit"))
                    result.directories += 1
            continue
        child_dirs: list[tuple[Path, str, int]] = []
        for entry in entries:
            rel = normalize_repo_path(f"{rel_dir}/{entry.name}" if rel_dir else entry.name)
            depth_of = depth + 1
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                result.skipped.append(SkippedItem(rel, "unreadable"))
                continue
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                result.skipped.append(SkippedItem(rel, "symlink_skipped"))
                continue
            is_dir = stat.S_ISDIR(mode)
            if path_is_excluded_dir(entry.name, rel):
                if is_dir:
                    result.skipped.append(SkippedItem(rel, "excluded_dependency_dir"))
                continue
            if matcher.ignored(rel, is_dir):
                origin = "gitignore" if any(
                    r.source == ".gitignore" and r.base == rel_dir for r in matcher._rules  # noqa: SLF001
                ) else "config"
                result.skipped.append(
                    SkippedItem(rel, "ignored_by_gitignore" if origin == "gitignore" else "ignored_by_config")
                )
                continue
            if is_dir:
                if depth_of > config.max_depth:
                    result.skipped.append(SkippedItem(rel, "depth_limit"))
                    continue
                child_dirs.append((Path(entry.path), rel, depth_of))
                continue
            if not stat.S_ISREG(mode):
                result.skipped.append(SkippedItem(rel, "special_file"))
                continue
            files_seen += 1
            if files_seen > config.max_files:
                result.skipped.append(SkippedItem(rel, "file_count_limit"))
                continue
            if st.st_size > config.max_file_bytes:
                result.skipped.append(
                    SkippedItem(rel, "oversized_file", f"{st.st_size} bytes")
                )
                continue
            if _is_sample_binary(Path(entry.path)):
                result.skipped.append(SkippedItem(rel, "binary_file"))
                continue
            if result.total_bytes + st.st_size > config.max_total_bytes:
                result.skipped.append(SkippedItem(rel, "byte_budget_limit"))
                continue
            result.total_bytes += st.st_size
            language = _language_for(entry.name)
            result.counts[language] = result.counts.get(language, 0) + 1
            result.languages[language] = result.languages.get(language, 0) + 1
            if entry.name in MANIFEST_NAMES:
                result.manifests.append(rel)
            if any(rel.startswith(prefix) or rel == prefix for prefix in CONFIG_PREFIXES):
                result.configs.append(rel)
            if _SENSITIVE_NAME.search(entry.name):
                result.sensitive_like_names.append(rel)
        for item in reversed(child_dirs):
            stack.append(item)

    result.manifests.sort()
    result.configs.sort()
    result.sensitive_like_names.sort()
    result.counts["total_files"] = sum(
        count for language, count in result.counts.items() if language != "total_files"
    )
    result.counts["directories"] = result.directories
    result.counts["skipped"] = len(result.skipped)
    return result


def describe_inventory(result: InventoryResult) -> list[str]:
    """Plain-text lines for the CLI (paths and counts only, never contents)."""
    lines = [
        f"scope: {result.scope_root}",
        f"scope id: {result.scope_id}",
        f"generated: {result.generated_at}",
        f"files examined: {result.counts.get('total_files', 0)}",
        f"directories: {result.directories}",
        f"text bytes counted: {result.total_bytes}",
    ]
    if result.languages:
        langs = ", ".join(f"{name}={count}" for name, count in sorted(result.languages.items()))
        lines.append(f"languages: {langs}")
    if result.manifests:
        lines.append(f"manifests ({len(result.manifests)}): {', '.join(result.manifests[:20])}")
    if result.configs:
        lines.append(f"ci/config ({len(result.configs)}): {', '.join(result.configs[:20])}")
    if result.sensitive_like_names:
        lines.append(
            "sensitive-looking file names (contents not read for secrets): "
            + ", ".join(result.sensitive_like_names[:20])
        )
    summary = result.skip_counts()
    if summary:
        rendered = ", ".join(f"{reason}={count}" for reason, count in sorted(summary.items()))
        lines.append(f"skipped content ({len(result.skipped)}): {rendered}")
    lines.append("code executed: no; file contents printed: no")
    return lines


def skipped_by_reason(result: InventoryResult, reason: str) -> Iterable[SkippedItem]:
    return (item for item in result.skipped if item.reason == reason)
