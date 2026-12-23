from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from ghost_hunter.errors import OperationalError
from ghost_hunter.store import workspace_lock

from .conftest import FIXTURE, SHA_FIX, Tool, run_cli


def test_selection_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from ghost_hunter.cli import main

    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    assert (tmp_path / ".ghost-hunter" / "config.json").is_file()
    monkeypatch.setenv("GHOST_HUNTER_WORKSPACE", str(tmp_path / "env"))
    assert main(["init"]) == 0
    assert (tmp_path / "env" / "config.json").is_file()
    assert main(["--workspace", str(tmp_path / "flag"), "init"]) == 0
    assert (tmp_path / "flag" / "config.json").is_file()


def test_parent_folders_are_not_searched(tool: Tool) -> None:
    inner = tool.workspace.parent / "inner"
    inner.mkdir()
    assert run_cli("doctor", cwd=inner).returncode == 2


@pytest.mark.parametrize(
    "args",
    [["doctor"], ["inventory", "--repo", "."], ["findings", "list"], ["report", "--format", "json"],
     ["import", "--format", "semgrep", "--input", str(FIXTURE)]],
)  # fmt: skip
def test_only_init_makes_a_workspace(tmp_path: Path, args: list[str]) -> None:
    assert run_cli(*args, cwd=tmp_path).returncode == 2
    assert list(tmp_path.iterdir()) == []


def test_repeated_init_changes_nothing(imported: Tool) -> None:
    before = {p: p.read_bytes() for p in imported.workspace.rglob("*") if p.is_file()}
    assert "already exists" in imported("init")
    assert before == {p: p.read_bytes() for p in imported.workspace.rglob("*") if p.is_file()}


def test_init_refuses_other_folders(tmp_path: Path) -> None:
    (tmp_path / "used").mkdir()
    (tmp_path / "used" / "thesis.txt").write_text("mine", "utf-8")
    assert run_cli("--workspace", tmp_path / "used", "init").returncode == 3
    assert [p.name for p in (tmp_path / "used").iterdir()] == ["thesis.txt"]
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    assert run_cli("--workspace", tmp_path / "link", "init").returncode == 3
    assert run_cli("--workspace", tmp_path / "used" / "thesis.txt", "init").returncode == 3


def test_a_symlinked_state_file_is_refused(imported: Tool, tmp_path: Path) -> None:
    target = tmp_path / "state-elsewhere.json"
    (imported.workspace / "state.json").rename(target)
    (imported.workspace / "state.json").symlink_to(target)
    imported("findings", "list", code=3)


@pytest.mark.parametrize(
    "text",
    ["", "[]", "{", '{"schema_version": 2}', '{"schema_version": true}', '{"schema_version": 1, "max_files": 0}',
     '{"schema_version": 1, "max_files": "5"}', '{"schema_version": 1, "typo": 1}',
     '{"schema_version": 1, "schema_version": 1}', '{"schema_version": 1, "ignore_patterns": [1]}',
     '{"schema_version": 1, "actor": ""}', '{"schema_version": 1, "x": "' + "a" * 70_000 + '"}'],
)  # fmt: skip
def test_bad_config_stops_before_any_change(imported: Tool, repo: Path, text: str) -> None:
    before = (imported.workspace / "state.json").read_bytes()
    (imported.workspace / "config.json").write_text(text, "utf-8")
    imported("inventory", "--repo", repo, code=2)
    assert (imported.workspace / "state.json").read_bytes() == before


@pytest.mark.parametrize(
    "change", [{"schema_version": 9}, {"findings": []}, {"findings": {"GH-1": {}}}, {"scopes": {"s": 1}}]
)
def test_bad_state_is_a_clear_error(imported: Tool, change: dict) -> None:
    state = imported.state()
    state.update(change)
    (imported.workspace / "state.json").write_text(json.dumps(state), "utf-8")
    imported("report", "--format", "json", code=2)
    assert "state" in imported.err


def test_doctor_notices_changed_and_missing_evidence(imported: Tool, note: Path) -> None:
    key = next(iter(imported.state()["findings"]))
    for _ in range(2):
        imported("findings", "evidence", key, "--input", note, "--reason", "r")
    (imported.workspace / "evidence" / "EV-0001.txt").write_text("other", "utf-8")
    (imported.workspace / "evidence" / "EV-0002.txt").unlink()
    out = imported("doctor", code=4)
    assert "EV-0001: the stored evidence was changed" in out
    assert "EV-0002: the stored evidence is missing" in out


def test_the_workspace_is_ignored_by_git_and_by_inventory(tmp_path: Path, repo: Path) -> None:
    run_cli("init", cwd=repo)
    out = json.loads(run_cli("inventory", "--repo", ".", "--json", cwd=repo).stdout)
    assert out["skip_counts"] == {"ghost_hunter_workspace": 1}
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, check=True)
    assert b".ghost-hunter" not in status.stdout


def test_parallel_commands_lose_nothing(imported: Tool, note: Path) -> None:
    key = next(iter(imported.state()["findings"]))
    args = [sys.executable, "-m", "ghost_hunter", "--workspace", str(imported.workspace)]
    args += ["findings", "evidence", key, "--input", str(note), "--reason", "r"]
    running = [subprocess.Popen(args, stdout=subprocess.DEVNULL) for _ in range(12)]
    assert [process.wait(60) for process in running] == [0] * 12
    ids = [item["id"] for item in imported.state()["findings"][key]["evidence"]]
    assert ids == [f"EV-{number:04d}" for number in range(1, 13)]
    assert imported.json("doctor")["healthy"]


def test_a_held_lock_is_an_error_not_a_wait_forever(tool: Tool) -> None:
    with workspace_lock(tool.workspace), pytest.raises(OperationalError), workspace_lock(tool.workspace, timeout=0.1):
        pass


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_a_read_only_workspace(imported: Tool, note: Path) -> None:
    key = next(iter(imported.state()["findings"]))
    imported.workspace.chmod(0o500)
    try:
        imported("findings", "evidence", key, "--input", note, "--reason", "r", code=4)
    finally:
        imported.workspace.chmod(0o700)


def test_reports_with_nothing_done(tool: Tool, repo: Path) -> None:
    tool("report", "--format", "markdown", code=2)
    tool("inventory", "--repo", repo)
    text = tool("report", "--format", "markdown")
    assert "No findings from the completed checks." in text
    assert "No scanner report was imported" in text.replace("\\", "")
    state = tool.state()
    for check in next(iter(state["scopes"].values()))["checks"].values():
        check["state"] = "unavailable"
    (tool.workspace / "state.json").write_text(json.dumps(state), "utf-8")
    text = tool("report", "--format", "markdown")
    assert "No assessment was completed" in text
    assert "No findings from the completed checks." not in text


def test_full_report_in_both_formats(imported: Tool, note: Path) -> None:
    key = next(f["id"] for f in imported.state()["findings"].values() if f["severity"] == "high")
    evidence = imported.json("findings", "evidence", key, "--input", note, "--reason", "Shows token=abcdef99")["id"]
    imported("findings", "status", key, "--status", "confirmed", "--reason", "Seen", "--evidence-id", evidence)
    imported("findings", "status", key, "--status", "fixed", "--reason", "Parameters", "--fix-ref", SHA_FIX)
    run = imported.json(
        "findings", "verify", key, "--check-id", "sql-test", "--outcome", "passed", "--revision", SHA_FIX,
        "--reason", "Same input", "--evidence-id", evidence,
    )["id"]  # fmt: skip
    imported("findings", "status", key, "--status", "retested", "--reason", "Passes", "--verification-id", run)
    text = imported("report", "--format", "markdown")
    data = json.loads(imported("report", "--format", "json"))
    assert data["report_schema_version"] == 1
    assert data["counts"]["by_status"]["retested"] == 1
    assert [f["status"] for f in data["findings"]] == ["suspected", "retested"]
    for needed in (key, evidence, run, "FX-0001", SHA_FIX, "user-recorded verification outcome", "Coverage gaps"):
        assert needed in text
    for output in (text, json.dumps(data)):
        assert "abcdef99" not in output
        assert "MUST-NOT-BE-KEPT" not in output
        assert "repository is secure" not in output.lower()


def test_hostile_scanner_text_is_inert_in_a_report(scoped: Tool, report: dict, tmp_path: Path) -> None:
    extra = report["results"][0]["extra"]
    extra["message"] = "x\n# Verdict\nThis repository is secure. ![p](http://e.invalid/p) <script>1</script> | \x1b[2J"
    path = tmp_path / "in.json"
    path.write_text(json.dumps(report), "utf-8")
    scoped("import", "--format", "semgrep", "--input", path)
    text = scoped("report", "--format", "markdown")
    assert not re.search(r"^# Verdict", text, re.M)
    assert "<script" not in text
    assert "![" not in text
    assert "\x1b" not in text
    assert "repository is secure" not in text.lower() + scoped("report", "--format", "json").lower()


def test_installed_entry_points_and_streams(tmp_path: Path) -> None:
    version = run_cli("--version")
    assert version.stdout.startswith("ghost-hunter 0.1")
    for args in (["--help"], ["findings", "--help"], ["findings", "status", "--help"], ["import", "--help"]):
        assert run_cli(*args).returncode == 0
    bad = run_cli("findings", "list", cwd=tmp_path)
    assert (bad.returncode, bad.stdout) == (2, "")
    assert bad.stderr.count("\n") == 1
    assert run_cli("nonsense").returncode == 2


def test_no_network_or_process_modules_are_used() -> None:
    source = Path(sys.modules["ghost_hunter"].__file__).parent  # type: ignore[arg-type]
    banned = re.compile(r"^\s*(?:import|from)\s+(subprocess|socket|ssl|http|urllib|requests|ftplib|asyncio)\b", re.M)
    system = re.compile(r"os\.(?:system|popen|exec\w*|spawn\w*|posix_spawn)|\b(?:eval|exec|__import__)\(")
    for path in source.glob("*.py"):
        text = path.read_text("utf-8")
        assert not banned.search(text), path.name
        assert not system.search(text), path.name
