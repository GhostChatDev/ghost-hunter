"""Report rendering: Markdown and JSON, both redacted and bounded.

The report contract (enforced by ``build_report`` / ``assert_no_overclaim`` and
by the tests):

* the reviewed scope and repository revision are shown (revision noted as
  unavailable when v0.1 could not obtain it),
* completed / failed / skipped / unavailable checks are listed separately,
* findings are grouped by status and then by severity,
* evidence is redacted and verification history is shown in full,
* remediation and remaining limitations are shown,
* with no findings the exact sentence ``No findings from the completed checks.``
  is printed, and the claim ``This repository is secure.`` is never emitted.
"""

from __future__ import annotations

from typing import Any

from . import (
    NO_FINDINGS_SENTENCE,
    REPORT_SCHEMA_VERSION,
    SECURE_CLAIM,
    SEVERITIES,
    STATUSES,
)
from .finding import summarise_statuses
from .redact import redact_untrusted
from .store import canonical_json_pretty
from .util import bounded_text, utc_now

MARKDOWN_LIMIT_CHARS = 2_000_000

STATUS_TITLES = {
    "suspected": "Suspected (unverified)",
    "reproduced": "Reproduced",
    "confirmed": "Confirmed",
    "rejected": "Rejected",
    "fixed": "Fixed (awaiting retest)",
    "retested": "Retested (verified)",
}


def _safe(text: Any, limit: int = 600) -> str:
    """Render untrusted text so it cannot act as instructions in the report."""
    if text is None:
        return ""
    return bounded_text(redact_untrusted(str(text), escape_markdown=True), limit)


def _plain(text: Any, limit: int = 600) -> str:
    """Same sanitising without Markdown escaping (single-line values)."""
    if text is None:
        return ""
    return bounded_text(redact_untrusted(str(text)), limit)


def build_report(
    *,
    workspace_name: str,
    scope: dict[str, Any] | None,
    inventory: dict[str, Any] | None,
    inventory_markdown: list[str] | None,
    findings: list[dict[str, Any]],
    checks: dict[str, dict[str, Any]],
    verify_runs: list[dict[str, Any]] | None = None,
    state_revision: int = 0,
    actor: str = "reviewer",
    figure_paths: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Assemble the report document consumed by both renderers."""
    checks_list = sorted(checks.values(), key=lambda item: str(item.get("name", "")))
    by_state: dict[str, list[dict[str, Any]]] = {
        state: [] for state in ("completed", "failed", "skipped", "unavailable")
    }
    for check in checks_list:
        state = str(check.get("state", "unavailable"))
        by_state.setdefault(state, []).append(check)
    grouped: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for status in STATUSES:
        group: dict[str, list[dict[str, Any]]] = {sev: [] for sev in SEVERITIES}
        for finding in findings:
            if finding.get("status") == status:
                sev = str(finding.get("severity", "unknown"))
                group.setdefault(sev, []).append(finding)
        grouped[status] = group
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": utc_now(),
        "generated_by": _plain(actor, 64),
        "workspace_name": _plain(workspace_name, 64),
        "state_revision": int(state_revision),
        "scope": scope or {},
        "inventory": inventory or {},
        "checks": {
            "all": [
                {
                    "name": _plain(item.get("name"), 200),
                    "state": item.get("state"),
                    "detail": _safe(item.get("detail"), 1000),
                    "at": item.get("at"),
                }
                for item in checks_list
            ],
            "counts": {state: len(items) for state, items in by_state.items()},
            "completed": [_plain(item.get("name"), 200) for item in by_state.get("completed", [])],
            "failed": [_plain(item.get("name"), 200) for item in by_state.get("failed", [])],
            "skipped": [_plain(item.get("name"), 200) for item in by_state.get("skipped", [])],
            "unavailable": [
                _plain(item.get("name"), 200) for item in by_state.get("unavailable", [])
            ],
        },
        "status_counts": summarise_statuses(findings),
        "findings": [dict(finding) for finding in findings],
        "grouped": grouped,
        "verify_runs": list(verify_runs or []),
        "figure_paths": dict(figure_paths or {}),
        "limits": _limits_text(findings, by_state),
        "no_findings_sentence": NO_FINDINGS_SENTENCE,
        "secure_claim": SECURE_CLAIM,
        "inventory_markdown": list(inventory_markdown or []),
    }


def _limits_text(
    findings: list[dict[str, Any]], by_state: dict[str, list[dict[str, Any]]]
) -> list[str]:
    limits = [
        "Ghost Hunter v0.1 does not execute inspected repository code, installers, "
        "hooks, builds or tests, and makes no network requests to the target.",
        "This report covers only the checks listed as completed; failed, skipped and "
        "unavailable checks produced no evidence and count as not verified.",
        "Imported scanner results are unverified leads until a reviewer records "
        "evidence and reproduces them.",
        "Redaction is best effort: review every export before sharing it.",
    ]
    deferred = sorted({item for finding in findings for item in finding.get("limitations", [])})
    for item in deferred[:20]:
        limits.append(_plain(item, 400))
    for state in ("failed", "skipped", "unavailable"):
        if by_state.get(state):
            limits.append(
                f"{len(by_state[state])} check(s) ended as {state}; they are not passes."
            )
    return limits


def assert_no_overclaim(text: str) -> None:
    """Refuse to emit a report that claims the repository is secure."""
    if SECURE_CLAIM.lower().rstrip(".") in text.lower():
        raise AssertionError("report would claim the repository is secure")


def render_markdown(report: dict[str, Any]) -> str:
    """Markdown report for humans; never claims a clean bill of health."""
    scope = report.get("scope") or {}
    inventory = report.get("inventory") or {}
    lines: list[str] = []
    add = lines.append
    add("# Ghost Hunter report")
    add("")
    add(f"Generated: {report.get('generated_at')} by {report.get('generated_by')}")
    add(f"Workspace: {report.get('workspace_name')} (state revision {report.get('state_revision')})")
    add("")
    add("## Reviewed scope")
    add("")
    if scope:
        root = _plain(scope.get("root"), 300) or "(not recorded)"
        add(f"- Scope: {root}")
        add(f"- Scope id: {_plain(scope.get('scope_id'), 80) or '(not recorded)'}")
        revision = _plain(scope.get("revision"), 80)
        add(f"- Repository revision: {revision or 'unavailable (not inspected by v0.1)'}")
        if scope.get("recorded_at"):
            add(f"- Scope recorded: {_plain(scope.get('recorded_at'), 40)}")
    else:
        add("- No scope recorded yet. Run `ghost-hunter inventory --repo PATH`.")
    if inventory:
        add("")
        add("### Inventory summary")
        add("")
        counts = inventory.get("counts") or {}
        add(f"- Files inventoried: {counts.get('files', 0)}")
        add(f"- Directories visited: {inventory.get('directories', 0)}")
        add(f"- Total inventoried bytes: {inventory.get('total_bytes', 0)}")
        add(f"- Inventory generated: {_plain(inventory.get('generated_at'), 40)}")
        skip_counts = inventory.get("skip_counts") or {}
        if skip_counts:
            rendered = ", ".join(f"{name}: {count}" for name, count in sorted(skip_counts.items()))
            add(f"- Skipped content (counts by reason): {rendered}")
        else:
            add("- Skipped content: none")
        languages = inventory.get("languages") or {}
        if languages:
            top = ", ".join(
                f"{name} ({count})"
                for name, count in sorted(languages.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
            )
            add(f"- Languages (by file count): {top}")
        for key, title in (("manifests", "Manifests"), ("configs", "CI / config files")):
            values = inventory.get(key) or []
            if values:
                shown = ", ".join(f"`{_plain(item, 120)}`" for item in values[:12])
                more = "" if len(values) <= 12 else f" (+{len(values) - 12} more)"
                add(f"- {title}: {shown}{more}")
        if inventory.get("inventory_markdown"):
            add("")
            lines.extend(str(item) for item in inventory["inventory_markdown"])
    add("")
    add("## Checks")
    add("")
    checks = report.get("checks") or {}
    counts = checks.get("counts") or {}
    add(
        "Completed: {c} · Failed: {f} · Skipped: {s} · Unavailable: {u}".format(
            c=counts.get("completed", 0),
            f=counts.get("failed", 0),
            s=counts.get("skipped", 0),
            u=counts.get("unavailable", 0),
        )
    )
    add("")
    for state, label in (
        ("completed", "Completed checks"),
        ("failed", "Failed checks (no evidence counted)"),
        ("skipped", "Skipped checks (no evidence counted)"),
        ("unavailable", "Unavailable checks (no evidence counted)"),
    ):
        names = checks.get(state) or []
        add(f"### {label}")
        add("")
        if names:
            for name in names:
                detail = ""
                for item in checks.get("all", []):
                    if item.get("name") == name:
                        detail = _safe(item.get("detail"), 300)
                        break
                add(f"- `{name}`" + (f" — {detail}" if detail else ""))
        else:
            add("- none")
        add("")
    add("## Findings")
    add("")
    findings = report.get("findings") or []
    if not findings:
        add(NO_FINDINGS_SENTENCE)
        add("")
    else:
        status_counts = report.get("status_counts") or {}
        summary = ", ".join(f"{status}: {count}" for status, count in status_counts.items())
        add(f"Total findings: {len(findings)} ({summary})")
        add("")
    for status in STATUSES:
        group = (report.get("grouped") or {}).get(status) or {}
        present = {sev: items for sev, items in group.items() if items}
        if not present:
            continue
        add(f"### {STATUS_TITLES.get(status, status)}")
        add("")
        for sev in SEVERITIES:
            items = present.get(sev) or []
            if not items:
                continue
            add(f"#### Severity: {sev}")
            add("")
            for finding in items:
                lines.extend(_finding_markdown(finding))
    add("## Verification runs")
    add("")
    runs = report.get("verify_runs") or []
    if runs:
        for run in runs:
            add(
                f"- {_plain(run.get('at'), 40)} · {_plain(run.get('check'), 200)} · "
                f"outcome: {_plain(run.get('outcome'), 40)} · "
                f"counts as passed: {'yes' if run.get('outcome') == 'passed' else 'no'} · "
                f"finding: {_plain(run.get('finding_id'), 40) or '-'}"
            )
    else:
        add("- none recorded")
    add("")
    add("## Remediation and remaining limitations")
    add("")
    for item in report.get("limits") or []:
        add(f"- {_safe(item, 500)}")
    add("")
    add("## Safety statement")
    add("")
    add(
        "No inspected repository code was executed and no target network was contacted. "
        "Imported scanner output and inspected files are treated as untrusted data."
    )
    add("")
    text = "\n".join(lines)
    assert_no_overclaim(text)
    return text


def _finding_markdown(finding: dict[str, Any]) -> list[str]:
    out: list[str] = []
    add = out.append
    add(f"##### {_plain(finding.get('id'), 40)} — {_safe(finding.get('title'), 300)}")
    add("")
    locations = finding.get("locations") or [{}]
    loc = locations[0]
    add(
        "| field | value |\n| --- | --- |\n"
        f"| category | {_safe(finding.get('category'), 80)} |\n"
        f"| severity | {_plain(finding.get('severity'), 40)} |\n"
        f"| confidence | {_plain(finding.get('confidence'), 40)} |\n"
        f"| status | {_plain(finding.get('status'), 40)} |\n"
        f"| location | `{_plain(loc.get('path'), 200)}:{loc.get('start_line', 0)}"
        f"-{loc.get('end_line', 0)}` |\n"
        f"| fingerprint | `{_plain(finding.get('fingerprint'), 60)}` |\n"
        f"| source tool | {_plain((finding.get('source') or {}).get('tool'), 40)} |\n"
        f"| original rule | {_plain((finding.get('source') or {}).get('rule_id'), 200)} |\n"
        f"| repository revision | "
        f"{_plain(finding.get('revision'), 80) or 'unavailable'} |"
    )
    add("")
    if finding.get("prerequisites"):
        add("Prerequisites (claimed, not verified):")
        for item in finding["prerequisites"][:10]:
            add(f"- {_safe(item, 300)}")
        add("")
    if finding.get("impact"):
        add(f"Potential impact: {_safe(finding.get('impact'), 600)}")
        add("")
    if finding.get("reproduction"):
        add("Reproduction notes:")
        for item in finding["reproduction"][:15]:
            add(f"1. {_safe(item, 300)}")
        add("")
    evidence = finding.get("evidence") or []
    add("Evidence references (redacted):")
    if evidence:
        for item in evidence[:20]:
            add(
                f"- `{_plain(item.get('id'), 40)}` {_plain(item.get('kind'), 60)} · "
                f"redacted: {'yes' if item.get('redacted', True) else 'no'} · "
                f"sha256 `{_plain(item.get('sha256'), 64) or '-'}` — "
                f"{_safe(item.get('summary'), 300)}"
            )
    else:
        add("- none recorded")
    add("")
    runs = finding.get("verification_runs") or []
    add("Verification history:")
    if runs:
        for run in runs[-20:]:
            counts = "counts as passed" if run.get("outcome") == "passed" else "does not count as passed"
            add(
                f"- `{_plain(run.get('id'), 40)}` {_safe(run.get('check'), 200)} · "
                f"outcome {_plain(run.get('outcome'), 30)} ({counts}) — "
                f"{_safe(run.get('detail'), 200)}"
            )
    else:
        add("- none recorded")
    add("")
    fix = finding.get("fix")
    add("Remediation:")
    add(f"- {_safe(finding.get('remediation'), 600) or 'not recorded yet'}")
    if fix:
        add(
            f"- linked fix `{_plain(fix.get('id'), 40)}`: "
            f"{_safe(fix.get('description'), 400)} "
            f"(ref: {_plain(fix.get('reference'), 200) or '-'})"
        )
    add("")
    if finding.get("limitations"):
        add("Known limitations:")
        for item in finding["limitations"][:10]:
            add(f"- {_safe(item, 300)}")
        add("")
    history = finding.get("history") or []
    if history:
        add("Status history:")
        for entry in history[-12:]:
            add(
                f"- {_plain(entry.get('at'), 40)}: {_plain(entry.get('from') or 'new', 30)} → "
                f"{_plain(entry.get('to'), 30)} by {_plain(entry.get('actor'), 40)} — "
                f"{_safe(entry.get('reason'), 300)}"
            )
        add("")
    return out


def render_json(report: dict[str, Any]) -> str:
    """Deterministic JSON report (sorted keys, same facts as Markdown)."""
    document = dict(report)
    document["findings"] = [
        _compact_finding(item) for item in (report.get("findings") or [])
    ]
    text = canonical_json_pretty(document)
    assert_no_overclaim(text)
    if len(text) > MARKDOWN_LIMIT_CHARS:
        raise ValueError("report exceeds the render size limit")
    return text


def _compact_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Bounded copy of a finding so a huge import cannot bloat the export."""
    out: dict[str, Any] = {}
    for key, value in finding.items():
        if isinstance(value, str):
            out[key] = bounded_text(redact_untrusted(value), 4000)
        else:
            out[key] = value
    return out
