from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

import pytest

from ghost_hunter.ignore import IgnoreMatcher

FILES = [
    "a.log", "b.txt", "keep.log", "docs/a.log", "docs/keep.log", "docs/x/y/z.md", "docs/z.md", "foo/bar/baz.c",
    "foo/baz.c", "x/foo/bar/q", "tmp/one", "src/tmp/two", "src/a1.c", "src/ab.c", "src/a-.c", "sp ace", "#hash",
    "!bang", "star*name", "deep/a/b/c/d.o", "deep/d.o", "axbxb", "axbxc", "out/x", "sub/out/x", "sub/n.tmp",
    "sub/keep.tmp", "sub/in/n.tmp", "trail ", "caf\u00e9.txt", "]", "a]b", "a^b",
]  # fmt: skip
ROOT_RULES = [
    "*.log\n!keep.log", "/docs", "docs/*.md", "docs/**/z.md", "**/baz.c", "foo/**", "foo/**/baz.c", "tmp/", "/tmp/",
    "src/a[0-9].c", "src/a[!0-9].c", "src/a[a-z-].c", "src/a?.c", "\\#hash", "\\!bang", "star\\*name", "sp ace",
    "a*b*b", "a*b", "**/foo/bar", "foo/bar", "*", "*\n!*/\n!*.c", "out", "# comment\n\n  \n*.txt", "trail\\ ",
    "trail ", "deep/**/d.o", "**", "a**b", "/*\n!/docs", "docs/\n!docs/a.log", "[]]", "a[]]b", "a[\\^]b", "a[^x]b",
    "caf?.txt", "x/", "**/", "foo//bar", "[z-a]", "[abc",
]  # fmt: skip


def ours(root: Path, files: list[str]) -> set[str]:
    matcher = IgnoreMatcher()
    for path in sorted(root.rglob(".gitignore"), key=lambda p: len(p.parts)):
        base = path.parent.relative_to(root).as_posix()
        matcher.add(path.read_text("utf-8"), "" if base == "." else base, "gitignore")
    out = set()
    for name in files:
        parts = name.split("/")
        folders = ["/".join(parts[:i]) for i in range(1, len(parts))]
        if any(matcher.ignored(folder, True) for folder in folders) or matcher.ignored(name, False):
            out.add(name)
    return out


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("nested", ["", "*.tmp\n!keep.tmp", "/in"])
def test_same_answers_as_git(tmp_path: Path, nested: str) -> None:
    for name in FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x", "utf-8")
    git = ["git", "-c", "core.excludesFile=/dev/null", "-C", str(tmp_path)]
    subprocess.run([*git, "init", "-q"], check=True)
    (tmp_path / "sub" / ".gitignore").write_text(nested, "utf-8")
    different = {}
    for rules in ROOT_RULES:
        (tmp_path / ".gitignore").write_text(rules + "\n", "utf-8")
        listed = subprocess.run(
            [*git, "ls-files", "-z", "--others", "--exclude-standard"], check=True, capture_output=True
        )
        kept = set(listed.stdout.decode("utf-8").split("\0"))
        expected = {name for name in FILES if name not in kept}
        if (got := ours(tmp_path, FILES)) != expected:
            different[rules] = got ^ expected
    # A backslash inside a class is dropped on purpose, and reported as unusable.
    different.pop("a[\\^]b", None)
    assert different == {}


def test_hostile_patterns_are_fast_or_dropped() -> None:
    matcher = IgnoreMatcher()
    matcher.add("\n".join(["*a" * 60 + "b", "**/a/" * 3 + "b", "**/a/" * 9 + "b", "?*" * 60 + "b"]), "", "gitignore")
    assert matcher.unusable == 1
    begin = time.monotonic()
    for path in ("a" * 250, "/".join(["a" * 40] * 12), "a/" * 200 + "c"):
        assert not matcher.ignored(path, False)
    assert time.monotonic() - begin < 2
