"""Shared helpers. Every credential in these tests is fake."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ghost_hunter.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "semgrep-synthetic.json"
SHA_OLD = "a" * 40
SHA_FIX = "b" * 40


class Tool:
    """Runs the CLI in-process against one workspace."""

    def __init__(self, workspace: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.workspace = workspace
        self.capsys = capsys
        self.err = ""

    def __call__(self, *args: object, code: int = 0) -> str:
        self.capsys.readouterr()
        got = main(["--workspace", str(self.workspace), *map(str, args)])
        out, self.err = self.capsys.readouterr()
        assert got == code, f"exit {got}, expected {code}: {self.err}"
        return out

    def json(self, *args: object) -> object:
        return json.loads(self(*args, "--json"))

    def state(self) -> dict:
        return json.loads((self.workspace / "state.json").read_text("utf-8"))


@pytest.fixture
def report() -> dict:
    return copy.deepcopy(json.loads(FIXTURE.read_text("utf-8")))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hi')\n", "utf-8")
    (root / "package.json").write_text("{}\n", "utf-8")
    return root


@pytest.fixture
def tool(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Tool:
    runner = Tool(tmp_path / "ws", capsys)
    runner("init")
    return runner


@pytest.fixture
def scoped(tool: Tool, repo: Path) -> Tool:
    tool("inventory", "--repo", repo)
    return tool


@pytest.fixture
def imported(scoped: Tool) -> Tool:
    scoped("import", "--format", "semgrep", "--input", FIXTURE)
    return scoped


@pytest.fixture
def note(tmp_path: Path) -> Path:
    path = tmp_path / "note.txt"
    path.write_text("The request returned another tenant's row.\n", "utf-8")
    return path


def run_cli(*args: object, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "ghost_hunter", *map(str, args)],
        capture_output=True, text=True, cwd=cwd, timeout=60, check=False,
    )  # fmt: skip
