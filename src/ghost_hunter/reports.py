"""Markdown and JSON reports, built from the saved workspace only.

Both show the same facts. Stored text was cleaned when it was saved; it is
cleaned again here, and in Markdown every untrusted value is escaped so it
can't become a link, an image, HTML or a heading.
"""

from __future__ import annotations

from typing import Any

from . import (
    CHECK_STATES,
    NO_FINDINGS_SENTENCE,
    REPORT_SCHEMA_VERSION,
    SEVERITIES,
    STATUSES,
    __version__,
)
from .lifecycle import VERIFICATION_SOURCE
from .redact import clean, drop_claim, markdown
from .store import Workspace
from .util import pretty_json, utc_now

NO_ASSESSMENT = "No assessment was completed: no check has finished for this scope."
NOT_SCANNED = (
    "No scanner report was imported. Inventory only lists files; it does not look for vulnerabilities."
)
STATUS_TITLES = {
    "suspected": "Suspected (not checked by a person)",
    "reproduced": "Reproduced",
    "confirmed": "Confirmed",
    "rejected": "Rejected",
    "fixed": "Fixed (not retested yet)",
    "retested": "Retested",
}
LIMITS = (
    "Ghost Hunter ran no code from this repository and contacted no network.",
    "Failed, skipped and unavailable checks are gaps, not clean results.",
    "Verification outcomes and actor names are what the reviewer typed. They are not proven.",
    "The history is an ordinary file. Someone with access to the workspace can edit it.",
    "Secret redaction is best effort. Read this report before you share it.",
)


def _clean_all(value: Any) -> Any:
    if isinstance(value, str):
        return drop_claim(clean(value))
    if isinstance(value, list):
        return [_clean_all(item) for item in value]
    if isinstance(value, dict):
        return {key: _clean_all(item) for key, item in value.items()}
    return value


def _order(finding: dict[str, Any]) -> tuple[Any, ...]:
    place = finding["locations"][0]
    return (
        STATUSES.index(finding["status"]),
        SEVERITIES.index(finding["severity"]),
        place["path"],
        place["start_line"],
        finding["id"],
    )


def build_report(ws: Workspace, scope: dict[str, Any]) -> dict[str, Any]:
    """The report as data. ``render_json`` prints exactly this."""
    findings = sorted(
        (item for item in ws.state["findings"].values() if item["scope_id"] == scope["scope_id"]),
        key=_order,
    )
    checks = {
        state: [
            {"name": name, "detail": check["detail"], "at": check["at"]}
            for name, check in sorted(scope["checks"].items())
            if check["state"] == state
        ]
        for state in CHECK_STATES
    }
    inventory = scope["inventory"]
    gaps = []
    if inventory["stopped_early"]:
        gaps.append(f"The inventory stopped early: {inventory['stopped_early']}.")
    gaps += [
        f"{inventory['skip_counts'][reason]} item(s) not inventoried: {reason}."
        for reason in inventory["coverage_gaps"]
    ]
    gaps += [f"Check {item['name']} {state}: {item['detail']}" for state in CHECK_STATES[1:] for item in checks[state]]
    if not scope["imports"]:
        gaps.append(NOT_SCANNED)
    summary = None
    if not findings:
        summary = NO_FINDINGS_SENTENCE if checks["completed"] else NO_ASSESSMENT
    return _clean_all(
        {
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "generator": f"ghost-hunter {__version__}",
            "generated_at": utc_now(),
            "scope": inventory,
            "checks": checks,
            "imports": scope["imports"],
            "summary": summary,
            "counts": {
                "total": len(findings),
                "by_status": {s: sum(f["status"] == s for f in findings) for s in STATUSES},
                "by_severity": {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES},
            },
            "findings": findings,
            "coverage_gaps": gaps,
            "limitations": list(LIMITS),
        }
    )


def render_json(report: dict[str, Any]) -> str:
    return pretty_json(report)


def _finding_lines(finding: dict[str, Any]) -> list[str]:
    source = finding["source"]
    place = finding["locations"][0]
    lines = [
        f"#### {finding['id']}: {markdown(finding['title'], 200)}",
        "",
        f"- Severity: {finding['severity']} (scanner label: {markdown(source['severity_label']) or 'none'})",
        f"- Confidence: {finding['confidence']} (scanner label: {markdown(source['confidence_label']) or 'none'})",
        f"- Location: {markdown(place['path'])}, line {place['start_line']} to {place['end_line']}",
        f"- Rule: {markdown(source['tool'])}, {markdown(source['rule_id'], 500)}",
        f"- Category: {markdown(finding['category'])}",
        f"- Revision scanned: {markdown(finding['revision']) or 'unknown'}",
        f"- Scanner message: {markdown(finding['description'], 2000)}",
    ]
    for key, title in (("cwe", "CWE"), ("owasp", "OWASP"), ("references", "References")):
        if source[key]:
            lines.append(f"- {title}: " + "; ".join(markdown(item) for item in source[key]))
    for key in ("prerequisites", "impact", "reproduction", "remediation"):
        lines.append(f"- {key.capitalize()}: {markdown(finding[key], 4000)}")
    lines += ["", "Evidence:", ""]
    lines += [
        f"- {item['id']} ({item['file']}, SHA-256 of the stored text {item['stored_sha256']}): "
        f"{markdown(item['reason'], 4000)}"
        for item in finding["evidence"]
    ] or ["- none recorded"]
    lines += ["", "Fixes:", ""]
    lines += [
        f"- {item['id']}: {markdown(item['reference'])}, revision {item['revision']}"
        for item in finding["fixes"]
    ] or ["- none recorded"]
    lines += ["", f"Verifications ({VERIFICATION_SOURCE.lower()}):", ""]
    lines += [
        f"- {item['id']}: {markdown(item['check_id'])} {item['outcome']} on revision {item['revision']}, "
        f"recorded {item['recorded_at']} by {markdown(item['recorded_by'])}. {markdown(item['reason'], 4000)}"
        for item in finding["verifications"]
    ] or ["- none recorded"]
    lines += ["", "History:", ""]
    for item in finding["history"]:
        links = [*item["evidence_ids"], item["fix_id"], item["verification_id"]]
        shown = ", ".join(link for link in links if link)
        lines.append(
            f"- {item['at']}: {item['from'] or 'new'} to {item['to']}, by {markdown(item['actor'])}. "
            f"{markdown(item['reason'], 4000)}" + (f" ({shown})" if shown else "")
        )
    lines += ["", "Limits of this finding:", ""]
    lines += [f"- {markdown(item, 1000)}" for item in finding["limitations"]]
    return [*lines, ""]


def render_markdown(report: dict[str, Any]) -> str:
    scope = report["scope"]
    lines = [
        "# Ghost Hunter report",
        "",
        f"Made {report['generated_at']} by {report['generator']}.",
        "",
        "## Scope",
        "",
        f"- Repository: {markdown(scope['root'], 1000)}",
        f"- Scope id: {scope['scope_id']}",
        f"- Revision: {scope['revision'] or 'unknown'} ({markdown(scope['revision_note'])})",
        f"- Inventory: {scope['files']} files in {scope['directories']} folders, {scope['inventoried_at']}",
    ]
    if scope["languages"]:
        top = sorted(scope["languages"].items(), key=lambda item: (-item[1], item[0]))[:8]
        lines.append("- Languages: " + ", ".join(f"{markdown(name)} {count}" for name, count in top))
    if scope["skip_counts"]:
        lines.append(
            "- Skipped: "
            + ", ".join(f"{markdown(reason)} {count}" for reason, count in scope["skip_counts"].items())
        )
    for key, title in (
        ("manifests", "Manifests"),
        ("configs", "CI and tool settings"),
        ("sensitive_names", "File names that often hold secrets (contents not checked)"),
    ):
        if scope[key]:
            more = scope["listed_totals"][key] - len(scope[key][:12])
            lines.append(
                f"- {title}: "
                + ", ".join(markdown(item, 300) for item in scope[key][:12])
                + (f" and {more} more" if more > 0 else "")
            )
    for item in report["imports"]:
        lines.append(
            f"- Imported {item['id']}: {markdown(item['tool'])} {markdown(item['tool_version'])}, "
            f"{item['results']} result(s), revision {item['revision'] or 'unknown'}, "
            f"input SHA-256 {item['input_sha256']}"
        )
    lines += ["", "## Checks", ""]
    for state in CHECK_STATES:
        shown = [f"{markdown(c['name'])} ({markdown(c['detail'], 1000)})" for c in report["checks"][state]]
        lines.append(f"- {state.capitalize()}: " + ("; ".join(shown) or "none"))
    lines += ["", "## Findings", ""]
    if report["summary"]:
        lines += [report["summary"], ""]
    else:
        counts = report["counts"]
        lines += [
            f"{counts['total']} finding(s): "
            + ", ".join(f"{count} {name}" for name, count in counts["by_status"].items() if count)
            + ".",
            "",
        ]
    group = None
    for finding in report["findings"]:
        current = (finding["status"], finding["severity"])
        if current != group:
            group = current
            lines += [f"### {STATUS_TITLES[current[0]]}, severity {current[1]}", ""]
        lines += _finding_lines(finding)
    lines += ["## Coverage gaps", ""]
    lines += [f"- {markdown(item, 1000)}" for item in report["coverage_gaps"]] or ["- none recorded"]
    lines += ["", "## Limits of this report", ""]
    lines += [f"- {item}" for item in report["limitations"]]
    return "\n".join(lines) + "\n"
