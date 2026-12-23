from __future__ import annotations

from itertools import product
from pathlib import Path

import pytest

from ghost_hunter import STATUSES
from ghost_hunter.lifecycle import ALLOWED_TRANSITIONS

from .conftest import FIXTURE, SHA_FIX, SHA_OLD, Tool


class Case:
    """One finding and short names for the commands on it."""

    def __init__(self, tool: Tool, note: Path) -> None:
        self.tool, self.note = tool, note
        self.id, self.other = sorted(tool.state()["findings"])

    @property
    def record(self) -> dict:
        return self.tool.state()["findings"][self.id]

    def evidence(self, finding: str | None = None) -> str:
        args = ("findings", "evidence", finding or self.id, "--input", self.note, "--reason", "Shows it")
        return self.tool.json(*args)["id"]

    def verify(self, outcome: str = "passed", revision: str = SHA_FIX, finding: str | None = None) -> str:
        finding = finding or self.id
        args = ["findings", "verify", finding, "--check-id", "tenant-test", "--outcome", outcome]
        args += ["--revision", revision, "--reason", "Same request as before"]
        return self.tool.json(*args, "--evidence-id", self.evidence(finding))["id"]

    def status(self, target: str, *extra: str, code: int = 0) -> str:
        return self.tool("findings", "status", self.id, "--status", target, "--reason", "Because", *extra, code=code)

    def go(self, target: str) -> None:
        """Take a legal road to a status."""
        if target in ("reproduced", "confirmed"):
            self.status(target, "--evidence-id", self.evidence())
        elif target == "rejected":
            self.status(target)
        elif target == "fixed":
            self.go("confirmed")
            self.status("fixed", "--fix-ref", SHA_FIX)
        elif target == "retested":
            self.go("fixed")
            self.status("retested", "--verification-id", self.verify())


@pytest.fixture
def case(imported: Tool, note: Path) -> Case:
    return Case(imported, note)


@pytest.mark.parametrize(("start", "target"), list(product(STATUSES, STATUSES)))
def test_every_pair_follows_the_matrix(case: Case, start: str, target: str) -> None:
    case.go(start)
    before = case.record
    extra = {
        "reproduced": lambda: ("--evidence-id", case.evidence()),
        "confirmed": lambda: ("--evidence-id", case.evidence()),
        "fixed": lambda: ("--fix-ref", SHA_FIX),
        "retested": lambda: ("--verification-id", case.verify()),
    }.get(target, tuple)()
    allowed = target in ALLOWED_TRANSITIONS[start]
    case.status(target, *extra, code=0 if allowed else 3)
    after = case.record
    assert after["status"] == (target if allowed else start)
    assert after["history"][: len(before["history"])] == before["history"]
    assert len(after["history"]) == len(before["history"]) + allowed


def test_the_matrix_is_the_documented_one() -> None:
    assert ALLOWED_TRANSITIONS == {
        "suspected": ("reproduced", "confirmed", "rejected"),
        "reproduced": ("confirmed", "rejected"),
        "confirmed": ("fixed", "rejected"),
        "fixed": ("retested", "confirmed"),
        "retested": ("confirmed",),
        "rejected": ("suspected",),
    }


def test_confirming_needs_evidence_of_this_finding(case: Case) -> None:
    case.status("confirmed", code=3)
    case.status("reproduced", code=3)
    case.status("confirmed", "--evidence-id", case.evidence(case.other), code=3)
    case.status("confirmed", "--evidence-id", "EV-9999", code=3)
    case.evidence()  # stored, but not named
    case.status("confirmed", code=3)
    assert case.record["status"] == "suspected"


def test_an_empty_reason_is_refused(case: Case) -> None:
    args = ("findings", "status", case.id, "--status", "rejected", "--reason")
    case.tool(*args, "  ", code=2)
    case.tool(*args, "\u200b", code=2)
    case.tool(*args, "x" * 5000, code=2)


def test_fixed_needs_a_reference_and_a_revision(case: Case) -> None:
    case.go("confirmed")
    case.status("fixed", code=3)
    case.status("fixed", "--fix-ref", " ", code=3)
    case.status("fixed", "--fix-ref", "PR 12", code=3)
    assert "--fix-revision" in case.tool.err
    case.status("fixed", "--fix-ref", "PR 12", "--fix-revision", "main", code=2)
    assert case.record["fixes"] == []
    case.status("fixed", "--fix-ref", "PR 12", "--fix-revision", SHA_FIX)
    assert case.record["fixes"][0]["revision"] == SHA_FIX


@pytest.mark.parametrize("outcome", ["failed", "skipped", "unavailable"])
def test_only_passed_counts(case: Case, outcome: str) -> None:
    case.go("fixed")
    case.status("retested", "--verification-id", case.verify(outcome), code=3)
    assert case.record["status"] == "fixed"


def test_a_retest_must_be_for_this_finding_this_fix_and_this_revision(case: Case) -> None:
    case.go("confirmed")
    too_early = case.verify()
    case.status("fixed", "--fix-ref", SHA_FIX)
    case.status("retested", code=3)
    case.status("retested", "--verification-id", too_early, code=3)
    case.status("retested", "--verification-id", case.verify(revision=SHA_OLD), code=3)
    case.status("retested", "--verification-id", case.verify(finding=case.other), code=3)
    assert case.record["status"] == "fixed"
    case.status("retested", "--verification-id", case.verify(revision=SHA_FIX[:9]))
    assert case.record["history"][-1]["fix_id"] == "FX-0001"


def test_an_old_pass_does_not_cover_a_second_fix(case: Case) -> None:
    case.go("retested")
    old = case.record["verifications"][-1]["id"]
    case.go("fixed")
    case.status("retested", "--verification-id", old, code=3)
    case.status("retested", "--verification-id", case.verify())
    assert [fix["id"] for fix in case.record["fixes"]] == ["FX-0001", "FX-0002"]


def test_reopening_keeps_every_record(case: Case) -> None:
    case.go("reproduced")
    case.go("rejected")
    case.status("suspected")
    record = case.record
    assert [entry["to"] for entry in record["history"]] == ["suspected", "reproduced", "rejected", "suspected"]
    assert len(record["evidence"]) == 1


def test_verification_is_labelled_as_user_recorded(case: Case) -> None:
    case.verify()
    run = case.record["verifications"][0]
    assert run["source"].startswith("User-recorded verification outcome")
    assert case.record["status"] == "suspected"
    args = ("findings", "verify", case.id, "--check-id", "x", "--reason", "y", "--revision", SHA_FIX)
    case.tool(*args, "--outcome", "passed", code=3)  # a pass without evidence
    case.tool(*args, "--outcome", "skipped")


def test_evidence_is_cleaned_and_named_by_id(case: Case) -> None:
    case.note.write_text("GET /x\nAuthorization: Bearer fake-token-123456\n\x1b[31mbody", "utf-8")
    key = case.evidence()
    stored = (case.tool.workspace / "evidence" / f"{key}.txt").read_text("utf-8")
    assert stored == "GET /x\nAuthorization: [REDACTED]\nbody"
    assert case.note.name not in str(case.record)
    assert case.tool.json("doctor")["healthy"]


def test_bad_evidence_is_refused(case: Case, tmp_path: Path) -> None:
    args = ("findings", "evidence", case.id, "--reason", "r", "--input")
    case.note.write_bytes(b"\x89PNG\x00")
    case.tool(*args, case.note, code=2)
    case.note.write_bytes(b"\xff\xfe")
    case.tool(*args, case.note, code=2)
    case.note.write_text("x" * 300_000, "utf-8")
    case.tool(*args, case.note, code=2)
    (tmp_path / "link").symlink_to(FIXTURE)
    case.tool(*args, tmp_path / "link", code=3)
    assert case.record["evidence"] == []
    assert list((case.tool.workspace / "evidence").iterdir()) == []


def test_a_symlinked_evidence_folder_is_refused(case: Case, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (case.tool.workspace / "evidence").rmdir()
    (case.tool.workspace / "evidence").symlink_to(outside)
    case.tool("findings", "evidence", case.id, "--reason", "r", "--input", case.note, code=3)
    assert list(outside.iterdir()) == []


def test_notes_fill_the_assessment_and_keep_older_ones(case: Case) -> None:
    for text in ("Use parameters", "Use the ORM. key=x api_key=fakefake99"):
        case.tool("findings", "note", case.id, "--field", "remediation", "--text", text)
    assert case.record["remediation"] == "Use the ORM. key=x api_key=[REDACTED]"
    assert [item["text"] for item in case.record["notes"]][0] == "Use parameters"
    assert case.record["impact"] == "not assessed"
    case.tool("import", "--format", "semgrep", "--input", FIXTURE)
    assert case.record["remediation"].startswith("Use the ORM")
    assert "Use the ORM" in case.tool("report", "--format", "markdown")
    case.tool("findings", "note", case.id, "--field", "impact", "--text", " ", code=2)


def test_a_finding_added_by_hand_goes_all_the_way(case: Case) -> None:
    args = ["findings", "add", "--guide", "authorization-tenant-isolation", "--title", "No owner check"]
    args += ["--line", 40, "--reason", "Seen with token=fakefake99", "--severity", "high"]
    added = case.tool.json(*args, "--path", "./src/orders.py")
    assert (added["status"], added["locations"][0]["path"]) == ("suspected", "src/orders.py")
    case.tool(*args, "--path", "src\\orders.py", code=2)
    assert added["id"] in case.tool.err
    case.tool(*args, "--path", "../orders.py", code=2)
    case.tool(*args[:-4], "--reason", " ", "--path", "a.py", code=2)
    case.id = added["id"]
    case.go("retested")
    text = case.tool("report", "--format", "markdown")
    assert "manual\\-review" in text
    assert "fakefake99" not in text
    case.tool("import", "--format", "semgrep", "--input", FIXTURE)
    assert case.record["status"] == "retested"


def test_unknown_finding(case: Case) -> None:
    case.tool("findings", "status", "GH-NOPE", "--status", "rejected", "--reason", "r", code=2)
