from __future__ import annotations

import json
from pathlib import Path

import pytest

from .conftest import FIXTURE, Tool

IMPORT = ("import", "--format", "semgrep", "--input")


def write(tmp_path: Path, document: object) -> Path:
    path = tmp_path / "in.json"
    path.write_text(document if isinstance(document, str) else json.dumps(document), "utf-8")
    return path


def test_findings_start_suspected_and_keep_separate_fields(imported: Tool) -> None:
    findings = sorted(imported.state()["findings"].values(), key=lambda f: f["severity"])
    high, medium = findings
    assert {f["status"] for f in findings} == {"suspected"}
    assert (high["severity"], high["confidence"]) == ("high", "low")
    assert (medium["severity"], medium["confidence"]) == ("medium", "unknown")
    assert high["source"]["rule_id"] == "python.lang.security.audit.synthetic-sql-string"
    assert high["source"]["severity_label"] == "ERROR"
    assert high["source"]["cwe"] == ["CWE-89: SQL Injection"]
    assert medium["locations"][0]["path"] == "src/app.py"
    assert high["impact"] == high["remediation"] == "not assessed"
    assert high["revision"] is None


def test_source_lines_and_secrets_are_not_stored(imported: Tool) -> None:
    raw = (imported.workspace / "state.json").read_text("utf-8")
    assert "MUST-NOT-BE-KEPT" not in raw
    assert "Fake-Hunter-22" not in raw


def test_importing_again_adds_nothing_in_any_order(imported: Tool, report: dict, tmp_path: Path) -> None:
    before = imported.state()["findings"]
    result = imported.json(*IMPORT, FIXTURE)
    assert (result["added"], result["already_known"]) == (0, 2)
    assert imported.state()["findings"] == before
    report["results"].reverse()
    report["results"].append(report["results"][0])
    result = imported.json(*IMPORT, write(tmp_path, report))
    assert (result["added"], result["repeated_in_report"]) == (0, 1)
    after = imported.state()
    assert after["findings"].keys() == before.keys()
    imports = next(iter(after["scopes"].values()))["imports"]
    assert [item["times_imported"] for item in imports] == [2, 1]


def test_import_keeps_the_lifecycle(imported: Tool) -> None:
    key = next(iter(imported.state()["findings"]))
    imported("findings", "status", key, "--status", "rejected", "--reason", "Test code only")
    before = imported.state()["findings"][key]
    imported(*IMPORT, FIXTURE)
    assert imported.state()["findings"][key] == before


def test_two_scopes_do_not_collide(imported: Tool, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    scope = imported.json("inventory", "--repo", other)["scope_id"]
    imported(*IMPORT, FIXTURE, code=2)  # which scope?
    imported(*IMPORT, FIXTURE, "--scope", scope)
    assert len(imported.state()["findings"]) == 4
    assert len(imported.json("findings", "list", "--scope", scope)) == 2


def bad_reports() -> dict[str, object]:
    def change(**fields: object) -> dict:
        document = json.loads(FIXTURE.read_text("utf-8"))
        document["results"][1].update(fields)
        return document

    return {
        "not json": "{SECRETMARK",
        "duplicate key": '{"results": [], "SECRETMARK": 1, "SECRETMARK": 2}',
        "nan": '{"results": [], "x": NaN}',
        "deep": "[" * 200_000,
        "huge number": '{"results": [], "x": ' + "9" * 6000 + "}",
        "list": [],
        "no results": {"errors": []},
        "results type": {"results": {}},
        "errors type": {"results": [], "errors": "SECRETMARK"},
        "absolute path": change(path="/etc/SECRETMARK"),
        "traversal": change(path="a/../../SECRETMARK"),
        "backslash traversal": change(path="a\\..\\..\\SECRETMARK"),
        "drive": change(path="C:\\SECRETMARK"),
        "unc": change(path="\\\\host\\SECRETMARK"),
        "control": change(path="a\x1b[31mSECRETMARK"),
        "surrogate": change(path="a\ud800SECRETMARK"),
        "path type": change(path=5),
        "rule type": change(check_id=["SECRETMARK"]),
        "line zero": change(start={"line": 0, "col": 1}),
        "line bool": change(start={"line": True, "col": 1}),
        "line text": change(start={"line": "SECRETMARK", "col": 1}),
        "line huge": change(end={"line": 10**12, "col": 1}),
        "end first": change(end={"line": 1, "col": 1}),
        "extra type": change(extra="SECRETMARK"),
        "metadata type": change(extra={"metadata": ["SECRETMARK"]}),
        "result type": {"results": ["SECRETMARK"]},
    }


@pytest.mark.parametrize("name", bad_reports())
def test_a_bad_report_changes_nothing_and_is_not_echoed(scoped: Tool, tmp_path: Path, name: str) -> None:
    before = (scoped.workspace / "state.json").read_bytes()
    out = scoped(*IMPORT, write(tmp_path, bad_reports()[name]), code=2)
    assert out == ""
    assert scoped.err
    assert "SECRETMARK" not in scoped.err
    assert (scoped.workspace / "state.json").read_bytes() == before


def test_size_and_result_limits(scoped: Tool, tmp_path: Path) -> None:
    config = json.loads((scoped.workspace / "config.json").read_text("utf-8"))
    config.update(max_results=1, max_import_bytes=100_000)
    (scoped.workspace / "config.json").write_text(json.dumps(config), "utf-8")
    scoped(*IMPORT, FIXTURE, code=2)
    assert "limit is 1" in scoped.err
    scoped(*IMPORT, write(tmp_path, " " * 100_001), code=2)
    assert "larger than" in scoped.err


def test_input_must_be_a_regular_file(scoped: Tool, tmp_path: Path) -> None:
    import os

    (tmp_path / "link.json").symlink_to(FIXTURE)
    os.mkfifo(tmp_path / "pipe")
    scoped(*IMPORT, tmp_path / "link.json", code=3)
    scoped(*IMPORT, tmp_path / "pipe", code=3)
    scoped(*IMPORT, tmp_path, code=3)
    scoped(*IMPORT, tmp_path / "missing", code=2)


@pytest.mark.parametrize(
    ("change", "state"),
    [
        ({"errors": [{"type": "SECRETMARK"}]}, "failed"),
        ({"errors": None}, "unavailable"),
        ({"paths": {"skipped": [{"path": "SECRETMARK"}]}}, "completed"),
    ],
)
def test_scan_problems_stay_visible(scoped: Tool, report: dict, tmp_path: Path, change: dict, state: str) -> None:
    report.update(change)
    if report["errors"] is None:
        del report["errors"]
    result = scoped.json(*IMPORT, write(tmp_path, report))
    assert result["scan"]["state"] == state
    assert "SECRETMARK" not in (scoped.workspace / "state.json").read_text("utf-8")
    if state != "completed":
        assert "semgrep\\-scan" in scoped("report", "--format", "markdown").split("## Coverage gaps")[1]


def test_new_semgrep_severity_names_and_long_metadata(scoped: Tool, report: dict, tmp_path: Path) -> None:
    extra = report["results"][0]["extra"]
    extra["severity"] = "CRITICAL"
    extra["metadata"]["references"] = ["https://example.invalid/" + "x" * 900] * 50
    extra["metadata"]["cwe"] = {"unexpected": "type"}
    scoped(*IMPORT, write(tmp_path, report))
    finding = next(f for f in scoped.state()["findings"].values() if f["severity"] == "critical")
    assert len(finding["source"]["references"]) == 10
    assert finding["source"]["cwe"] == []


def test_import_needs_a_scope(tool: Tool) -> None:
    tool(*IMPORT, FIXTURE, code=2)
    assert "inventory" in tool.err
