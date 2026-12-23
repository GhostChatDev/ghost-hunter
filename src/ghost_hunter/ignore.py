"""A small Git-style ignore matcher (never runs Git, no third-party packages).

Supported, and compared with real Git in ``tests/test_ignore.py``:
``.gitignore`` at any level, comments, ``!`` negation (last match wins),
trailing ``/`` (folders only), a ``/`` at the start or in the middle (anchored
to that ``.gitignore``), ``*``, ``?``, ``**/``, ``/**``, ``/**/``, classes such
as ``[a-z]`` and ``[!x]``, and backslash escapes.

Not supported: the user's global ignore file, ``.git/info/exclude``, POSIX
classes such as ``[[:alpha:]]``, and tracked files (Git keeps showing a tracked
file that matches a rule; this matcher does not know what is tracked).

Patterns come from an untrusted repository, so each one is translated to a
regex that cannot backtrack badly, and over-complex patterns are dropped and
counted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: Folder names never entered, whatever the ignore rules say.
DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", ".venv", "venv",
        ".tox", ".eggs", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle",
        ".next", ".nuxt", "target", "dist", "build",
    }
)

MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile", "Pipfile.lock",
        "poetry.lock", "uv.lock", "package.json", "package-lock.json", "pnpm-lock.yaml",
        "yarn.lock", "tsconfig.json", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "Gemfile",
        "Gemfile.lock", "composer.json", "composer.lock", "pom.xml", "build.gradle",
        "build.gradle.kts", "Package.swift", "Dockerfile", "docker-compose.yml",
        "docker-compose.yaml", "Makefile",
    }
)

CONFIG_PREFIXES: tuple[str, ...] = (
    ".github/workflows/", ".github/actions/", ".github/dependabot.yml", ".gitlab-ci.yml",
    ".circleci/", ".devcontainer/", ".pre-commit-config.yaml", "renovate.json",
)

MAX_PATTERN_CHARS = 256
MAX_DOUBLE_STARS = 3
MAX_RULES = 5_000


@dataclass(frozen=True)
class IgnoreRule:
    base: str  # folder that held the .gitignore ("" = the scope root)
    regex: re.Pattern[str]
    negated: bool
    dir_only: bool
    source: str

    def matches(self, rel_path: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        if self.base:
            if not rel_path.startswith(self.base + "/"):
                return False
            rel_path = rel_path[len(self.base) + 1 :]
        return self.regex.fullmatch(_bytewise(rel_path)) is not None


def _bytewise(text: str) -> str:
    """One character per UTF-8 byte: Git's ``?`` matches a byte, not a letter."""
    return text.encode("utf-8", "surrogatepass").decode("latin-1")


def _segment(segment: str) -> str:
    """One path segment as a regex. Stars cannot cross ``/``.

    Between two stars the first possible match is always good enough, so those
    parts are atomic groups and cannot backtrack.
    """
    fixed: list[str] = [""]
    i = 0
    while i < len(segment):
        ch = segment[i]
        if ch == "*":
            while i < len(segment) and segment[i] == "*":
                i += 1
            fixed.append("")
            continue
        if ch == "\\":
            if i + 1 >= len(segment):
                raise ValueError("pattern ends with a backslash")
            fixed[-1] += re.escape(segment[i + 1])
            i += 2
            continue
        if ch == "?":
            fixed[-1] += "[^/]"
        elif ch == "[":
            end = segment.find("]", i + 2 + (segment[i + 1 : i + 2] in ("!", "^")))
            if end == -1:
                raise ValueError("unclosed character class")
            body = segment[i + 1 : end]
            if "[:" in body or "\\" in body:
                raise ValueError("unsupported character class")
            negate = body[:1] in ("!", "^")
            body = (body[1:] if negate else body).replace("[", r"\[").replace("]", r"\]")
            body = body.replace("^", r"\^").replace("&&", r"&\&").replace("||", r"|\|").replace("~~", r"~\~")
            fixed[-1] += "(?!/)[" + ("^" if negate else "") + body + "]"
            i = end
        else:
            fixed[-1] += re.escape(ch)
        i += 1
    if len(fixed) == 1:
        return fixed[0]
    middle = "".join(f"(?>[^/]*?{part})" for part in fixed[1:-1] if part)
    return fixed[0] + middle + "[^/]*" + fixed[-1]


def _translate(pattern: str) -> str:
    segments = pattern.split("/")
    if segments[0] == "":  # leading slash: anchored
        segments = segments[1:]
    elif len(segments) == 1:  # a bare name matches at any depth
        segments = ["**", *segments]
    if segments.count("**") > MAX_DOUBLE_STARS:
        raise ValueError("too many ** segments")
    out = ""
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            out += ".+" if last else "(?:.*/)?"
        else:
            out += _segment(segment) + ("" if last else "/")
    return out


def _strip_trailing_spaces(line: str) -> str:
    stripped = line.rstrip(" ")
    slashes = len(stripped) - len(stripped.rstrip("\\"))
    return stripped + " " if stripped != line and slashes % 2 else stripped


class IgnoreMatcher:
    """Collected rules. Add a parent folder's rules before a child's."""

    def __init__(self) -> None:
        self._rules: list[IgnoreRule] = []
        self.unusable = 0

    def add(self, text: str, base: str, source: str) -> None:
        for raw in text.splitlines():
            line = _strip_trailing_spaces(raw)
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            line = line[1:] if negated else line
            dir_only = line.endswith("/")
            line = line[:-1] if dir_only else line
            if not line:
                continue
            if len(line) > MAX_PATTERN_CHARS or len(self._rules) >= MAX_RULES:
                self.unusable += 1
                continue
            try:
                regex = re.compile(_translate(_bytewise(line)), re.S)
            except (ValueError, re.error):
                self.unusable += 1
                continue
            self._rules.append(IgnoreRule(base, regex, negated, dir_only, source))

    def deciding_source(self, rel_path: str, is_dir: bool) -> str | None:
        """Source of the rule that excludes this path, or None when it is kept."""
        for rule in reversed(self._rules):
            if rule.matches(rel_path, is_dir):
                return None if rule.negated else rule.source
        return None

    def ignored(self, rel_path: str, is_dir: bool) -> bool:
        return self.deciding_source(rel_path, is_dir) is not None
