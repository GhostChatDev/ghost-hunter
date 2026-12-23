"""The shape of a finding, however it arrives: from a scanner or added by hand."""

from __future__ import annotations

from typing import Any

from . import SEVERITIES
from .errors import UsageError
from .fingerprint import finding_id_for, fingerprint_for
from .paths import normalize_repo_path
from .redact import clean_line
from .store import Workspace
from .util import int_in_range, required_text, utc_now

NOT_ASSESSED = "not assessed"
MANUAL_TOOL = "manual-review"
MAX_LINE = 10_000_000


def new_finding(
    *,
    scope_id: str,
    tool: str,
    rule_id: str,
    path: str,
    start: tuple[int, int],
    end: tuple[int, int],
    title: str,
    description: str,
    category: str,
    severity: str,
    confidence: str,
    revision: str | None,
    source: dict[str, Any],
    limitation: str,
) -> dict[str, Any]:
    """A ``suspected`` finding with cleaned text. ``path`` must be normalised already."""
    fingerprint = fingerprint_for(
        scope_id=scope_id,
        source_tool=tool,
        rule_id=rule_id,
        path=path,
        start_line=start[0],
        start_col=start[1],
        end_line=end[0],
        end_col=end[1],
    )
    now = utc_now()
    return {
        "id": finding_id_for(fingerprint),
        "fingerprint": fingerprint,
        "scope_id": scope_id,
        "revision": revision,
        "title": clean_line(title, 200),
        "description": clean_line(description, 2000),
        "category": clean_line(category, 80),
        "severity": severity,
        "confidence": confidence,
        "status": "suspected",
        "source": {"tool": tool, "rule_id": clean_line(rule_id, 500), **source},
        "locations": [
            {
                "path": clean_line(path, 600),
                "start_line": start[0],
                "start_col": start[1],
                "end_line": end[0],
                "end_col": end[1],
            }
        ],
        # Only a reviewer can fill these; a scanner's guess is not an assessment.
        "prerequisites": NOT_ASSESSED,
        "impact": NOT_ASSESSED,
        "reproduction": NOT_ASSESSED,
        "remediation": NOT_ASSESSED,
        "limitations": [limitation],
        "import_provenance": None,
        "notes": [],
        "evidence": [],
        "verifications": [],
        "fixes": [],
        "history": [],
        "created_at": now,
        "updated_at": now,
    }


def insert_finding(ws: Workspace, finding: dict[str, Any], actor: str, reason: str) -> None:
    """Add a finding that is not in the workspace yet, with its first history entry."""
    if finding["id"] in ws.state["findings"]:  # 48-bit collision: use the full fingerprint
        finding["id"] = "GH-" + finding["fingerprint"].split("_", 1)[1].upper()
    finding["history"].append(
        {
            "from": None,
            "to": "suspected",
            "at": finding["created_at"],
            "actor": actor,
            "reason": reason,
            "evidence_ids": [],
            "fix_id": None,
            "verification_id": None,
            "sequence": ws.next_sequence(),
        }
    )
    ws.state["findings"][finding["id"]] = finding


def add_manual(
    ws: Workspace,
    scope: dict[str, Any],
    *,
    guide: str,
    title: str,
    path: str,
    line: int,
    severity: str,
    revision: str | None,
    reason: str,
) -> dict[str, Any]:
    """Record something a person or an agent found by reading the code."""
    if severity not in SEVERITIES:
        raise UsageError(f"--severity must be one of {', '.join(SEVERITIES)}")
    why = required_text(reason, "--reason")
    name = required_text(title, "--title", 200)
    rule = required_text(guide, "--guide", 80)
    position = int_in_range(line, "--line", 1, MAX_LINE)
    finding = new_finding(
        scope_id=scope["scope_id"],
        tool=MANUAL_TOOL,
        # The title belongs to the identity: one line can have two problems.
        rule_id=f"{rule}: {name}",
        path=normalize_repo_path(path),
        start=(position, 1),
        end=(position, 1),
        title=name,
        description=why,
        category=rule,
        severity=severity,
        confidence="unknown",
        revision=revision,
        source={"severity_label": None, "confidence_label": None, "cwe": [], "owasp": [], "references": []},
        limitation="Added by hand. The severity is the reviewer's own view.",
    )
    for known in ws.state["findings"].values():
        if known["fingerprint"] == finding["fingerprint"]:
            raise UsageError(f"this finding is already recorded as {known['id']}")
    insert_finding(ws, finding, clean_line(ws.config.actor, 64), why)
    return finding
