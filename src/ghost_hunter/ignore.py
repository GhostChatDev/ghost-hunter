"""A self-written Git-style ignore matcher (no Git, no third-party packages).

Supported (tested in ``tests/test_inventory.py``)
-------------------------------------------------
* ``.gitignore`` files at any directory level inside the scope.
* Blank lines and ``#`` comments.
* ``!pattern`` negation, with later rules winning over earlier ones.
* Trailing ``/`` (directory-only), leading ``/`` (anchored to the
  ``.gitignore`` directory).
* ``*`` and ``?`` (never crossing ``/``), ``**`` (crossing directories),
  ``**/`` prefix, ``/**`` suffix, and single-character classes ``[abc]``,
  ``[a-z]``, ``[!x]``.

Not supported (deliberately, and never claimed as compatible)
-------------------------------------------------------------
* ``core.excludesFile`` / the user's global Git ignore file.
* ``.git/info/exclude``.
* Escaped trailing spaces and ``\\#``/``\\!`` escapes beyond a simple backslash.
* Re-including a file inside a directory that is already excluded: excluded
  directories are pruned during traversal (the same practical result as Git).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

#: Directory names never traversed, before ignore rules are consulted.
DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "vendor",
        ".venv",
        "venv",
        ".tox",
        ".eggs",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".gradle",
        ".next",
        ".nuxt",
        "target",
        "dist",
        "build",
    }
)

#: Files that are dependency or environment metadata rather than project source.
MANIFEST_NAMES: tuple[str, ...] = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "Pipfile",
    "poetry.lock",
    "uv.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "tsconfig.json",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    ".dockerignore",
    "Makefile",
    "justfile",
    ".gitignore",
    ".gitattributes",
    ".nvmrc",
    ".python-version",
    ".tool-versions",
)

#: Configuration and CI files summarised in inventory (paths, never contents).
CONFIG_PREFIXES: tuple[str, ...] = (
    ".github/workflows/",
    ".github/actions/",
    ".gitlab-ci.yml",
    ".circleci/",
    ".devcontainer/",
    ".editorconfig",
    ".pre-commit-config.yaml",
    "renovate.json",
    ".github/dependabot.yml",
)


@dataclass(frozen=True)
class IgnoreRule:
    base: str  # repository-relative directory the .gitignore lived in ("" = root)
    pattern: str
    regex: re.Pattern[str]
    negated: bool
    dir_only: bool
    source: str  # which .gitignore file defined it (relative path)

    def matches(self, rel_path: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        candidate = rel_path
        if self.base:
            prefix = self.base + "/"
            if not candidate.startswith(prefix):
                return False
            candidate = candidate[len(prefix):]
        return self.regex.fullmatch(candidate) is not None


def _translate(pattern: str) -> str:
    """Translate one gitignore glob (already stripped of !, /, trailing /)."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    anchored = pattern.startswith("/")
    body = pattern[1:] if anchored else pattern
    n = len(body)
    if not anchored and "/" not in body:
        # A bare name matches at any depth below the .gitignore directory.
        out.append("(?:.*/)?")
    while i < n:
        ch = body[i]
        if ch == "*":
            if body.startswith("**", i):
                # Consume the run of stars.
                j = i
                while j < n and body[j] == "*":
                    j += 1
                if j < n and body[j] == "/":
                    out.append("(?:.*/)?")
                    i = j + 1
                else:
                    out.append(".*")
                    i = j
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            end = body.find("]", i + 1)
            if end == -1:
                out.append(re.escape(ch))
                i += 1
                continue
            inner = body[i + 1 : end]
            if inner.startswith("!"):
                inner = "^" + inner[1:]
            out.append("[" + inner.replace("\\", "\\\\") + "]")
            i = end + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def parse_ignore_lines(text: str, base: str, source: str) -> list[IgnoreRule]:
    """Parse one ``.gitignore`` file's text into rules (bounded by the caller)."""
    rules: list[IgnoreRule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        if not line:
            continue
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        if not line:
            continue
        pattern = line
        try:
            regex = re.compile(_translate(pattern))
        except re.error:
            continue  # an unusable pattern is skipped, never fatal
        rules.append(
            IgnoreRule(
                base=base,
                pattern=pattern,
                regex=regex,
                negated=negated,
                dir_only=dir_only,
                source=source,
            )
        )
    return rules


class IgnoreMatcher:
    """Applies the collected rules; later (deeper) rules win."""

    def __init__(self, rules: list[IgnoreRule] | None = None) -> None:
        self._rules: list[IgnoreRule] = list(rules or ())

    def extend(self, rules: list[IgnoreRule]) -> None:
        self._rules.extend(rules)

    def add_file(self, text: str, base: str, source: str) -> None:
        self.extend(parse_ignore_lines(text, base, source))

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def ignored(self, rel_path: str, is_dir: bool) -> bool:
        """True when the final matching rule for this path is an exclude rule."""
        decision = False
        for rule in self._rules:
            if rule.matches(rel_path, is_dir):
                decision = not rule.negated
        return decision

    def last_source(self, rel_path: str, is_dir: bool) -> str | None:
        """Source of the rule that decided this path (None when nothing matched)."""
        source: str | None = None
        for rule in self._rules:
            if rule.matches(rel_path, is_dir):
                source = rule.source
        return source

    def matcher_for_subtree(self, base: str) -> "IgnoreMatcher":
        """Rules that apply inside ``base`` (used when walking subdirectories)."""
        return self


def path_is_excluded_dir(name: str, rel_path: str, extra: frozenset[str] = frozenset()) -> bool:
    """Dependency/VCS directory check by name (fast, before rule evaluation)."""
    if name in DEFAULT_EXCLUDED_DIRS or name in extra:
        return True
    return PurePosixPath(rel_path).name in DEFAULT_EXCLUDED_DIRS
