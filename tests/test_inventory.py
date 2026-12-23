from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ghost_hunter.config import Config
from ghost_hunter.errors import UsageError
from ghost_hunter.gitmeta import read_revision
from ghost_hunter.inventory import take_inventory

SHA = "0123456789abcdef0123456789abcdef01234567"


def test_counts_and_lists(repo: Path) -> None:
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("on: push\n", "utf-8")
    (repo / ".env").write_text("TOKEN=fake-value-123\n", "utf-8")
    out = take_inventory(repo, Config())
    assert out["files"] == 4
    assert out["languages"]["Python"] == 1
    assert out["manifests"] == ["package.json"]
    assert out["configs"] == [".github/workflows/ci.yml"]
    assert out["sensitive_names"] == [".env"]
    assert "fake-value" not in str(out)
    assert out["coverage_gaps"] == []


def test_skips_are_counted_with_reasons(repo: Path, tmp_path: Path) -> None:
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "x.js").write_text("x", "utf-8")
    (repo / "blob.bin").write_bytes(b"\x00\x01" * 10)
    (repo / "big.txt").write_text("x" * 500, "utf-8")
    (repo / "link").symlink_to(tmp_path)
    (repo / "bad\x1b[31mname").write_text("x", "utf-8")
    (repo / "x.tmp").write_text("x", "utf-8")
    (repo / "x.cfgignored").write_text("x", "utf-8")
    (repo / "src" / ".gitignore").write_text("*.tmp\n", "utf-8")
    (repo / "src" / "y.tmp").write_text("x", "utf-8")
    (repo / "build").write_text("a file, not a build folder", "utf-8")
    os.mkfifo(repo / "pipe")
    out = take_inventory(repo, Config(max_file_bytes=400, ignore_patterns=["*.cfgignored"]))
    assert out["skip_counts"] == {
        "dependency_or_build_folder": 1, "binary_file": 1, "oversized_file": 1, "symlink": 1, "unsafe_name": 1,
        "ignored_by_config": 1, "ignored_by_gitignore": 1, "special_file": 1,
    }  # fmt: skip
    assert out["files"] == 5  # app.py, package.json, x.tmp, build, src/.gitignore
    assert out["coverage_gaps"] == ["oversized_file", "unsafe_name"]
    assert "\x1b" not in str(out)


def test_limits_stop_the_walk_and_say_so(repo: Path) -> None:
    for number in range(30):
        (repo / f"f{number}.py").write_text("x", "utf-8")
    assert take_inventory(repo, Config(max_files=5))["stopped_early"]
    deep = take_inventory(repo, Config(max_depth=1, max_total_bytes=3))
    assert deep["skip_counts"]["byte_budget_limit"] > 0
    (repo / "a" / "b" / "c").mkdir(parents=True)
    assert take_inventory(repo, Config(max_depth=2))["skip_counts"] == {"depth_limit": 1}


def test_skipped_list_is_bounded(repo: Path) -> None:
    for number in range(260):
        (repo / f"l{number}").symlink_to("nowhere")
    out = take_inventory(repo, Config())
    assert len(out["skipped"]) == 200
    assert out["skipped_not_listed"] == 60


def test_the_repository_is_not_changed_and_nothing_runs(repo: Path) -> None:
    marker = repo.parent / "ran"
    (repo / "setup.py").write_text(f"open({str(marker)!r}, 'w')\n", "utf-8")
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text(f"[core]\n\tfsmonitor = touch {marker}\n", "utf-8")
    before = sorted((str(p), p.stat().st_mtime_ns) for p in repo.rglob("*"))
    take_inventory(repo, Config())
    assert before == sorted((str(p), p.stat().st_mtime_ns) for p in repo.rglob("*"))
    assert not marker.exists()


def test_missing_repository(tmp_path: Path) -> None:
    with pytest.raises(UsageError):
        take_inventory(tmp_path / "nope", Config())


def git(root: Path, *args: str) -> str:
    base = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    return subprocess.run([*base, *args], check=True, capture_output=True, text=True).stdout.strip()


def test_revision_from_a_real_repository(repo: Path) -> None:
    assert read_revision(repo)[0] is None
    git(repo, "init", "-q")
    assert read_revision(repo)[0] is None
    git(repo, "add", ".")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-qm", "x")
    head = git(repo, "rev-parse", "HEAD")
    assert read_revision(repo)[0] == head
    git(repo, "pack-refs", "--all")
    assert read_revision(repo) == (head, "read from .git/packed-refs")
    git(repo, "checkout", "-q", "--detach")
    assert read_revision(repo)[0] == head


@pytest.mark.parametrize(
    "head", ["ref: ../../secret", "ref: refs/heads/../../../x", "ref: refs/heads/evil", "", "\x00"]
)
def test_hostile_git_metadata_is_unavailable(repo: Path, tmp_path: Path, head: str) -> None:
    (tmp_path / "outside").write_text(SHA, "utf-8")
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "refs" / "heads" / "evil").symlink_to(tmp_path / "outside")
    (repo / ".git" / "HEAD").write_text(head, "utf-8")
    assert read_revision(repo)[0] is None


def test_worktree_pointer_is_not_followed(repo: Path, tmp_path: Path) -> None:
    (repo / ".git").write_text(f"gitdir: {tmp_path}\n", "utf-8")
    revision, note = read_revision(repo)
    assert revision is None
    assert "worktree" in note
