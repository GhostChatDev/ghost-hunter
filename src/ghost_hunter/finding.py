"""The finding record and its lifecycle.

Separate fields, never blended: ``severity`` (how bad it would be) and
``confidence`` (how sure we are the problem is real) are independent, and both
are independent of ``status`` (how far the review has got).

Lifecycle (the only allowed transitions; everything else is refused and the
refusal is recorded as a *blocked* attempt in the audit history):

    suspected  -> reproduced | confirmed | rejected
    reproduced -> confirmed | rejected
    confirmed  -> fixed | rejected
    fixed      -> retested | rejected
    retested   -> rejected          (a regression can be reopened to suspected)
    rejected   -> suspected         (reopen, reason required)

Rules enforced here, not by documentation:

* An import always starts at ``suspected``; a scanner can never confirm.
* ``confirmed`` requires at least one linked evidence reference **and** a
  recorded reason.
* ``retested`` requires a linked fix reference **and** a verification run whose
  outcome is ``passed``. Failed, skipped and unavailable runs never count.
* Every status change appends an audit entry; the history is never rewritten.
"""

from __future__ import annotations

from typing import Any

from . import CHECK_STATES, CONFIDENCES, SEVERITIES, STATUSES, VERIFY_OUTCOMES
from .errors import PolicyError, TransitionError, UsageError
from .redact import redact_untrusted
from .util import bounded_text, utc_now

ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "suspected": ("reproduced", "confirmed", "rejected"),
    "reproduced": ("confirmed", "rejected"),
    "confirmed": ("fixed", "rejected"),
    "fixed": ("retested", "rejected"),
    "retested": ("rejected",),
    "rejected": ("suspected", "confirmed", "fixed", "retested"),
}

#: Transitions that a reviewer may only take with supporting records.
EVIDENCE_REQUIRED = frozenset({"confirmed"})
FIX_REQUIRED = frozenset({"retested"})

MAX_LIST_ITEMS = 40
MAX_HISTORY = 500


def _clean_list(values: Any, field: str) -> list[str]:
    if values in (None, ""):
        return []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list) or len(values) > MAX_LIST_ITEMS:
        raise UsageError(f"{field} must be a list of at most {MAX_LIST_ITEMS} strings")
    cleaned: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise UsageError(f"each {field} entry must be a nonempty string")
        cleaned.append(bounded_text(redact_untrusted(item.strip()), 1000))
    return cleaned


def new_finding(
    *,
    fingerprint: str,
    finding_id: str,
    scope_id: str,
    source_tool: str,
    source_rule_id: str,
    title: str,
    category: str,
    severity: str,
    confidence: str,
    locations: list[dict[str, Any]],
    revision: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    tool_reference: dict[str, Any] | None = None,
    prerequisites: list[str] | None = None,
    impact: str = "",
    reproduction: list[str] | None = None,
    remediation: str = "",
    limitations: list[str] | None = None,
    scanner_severity_raw: str | None = None,
) -> dict[str, Any]:
    """Build a normalised finding in the initial ``suspected`` state."""
    if severity not in SEVERITIES:
        raise UsageError(f"unknown severity {severity!r}")
    if confidence not in CONFIDENCES:
        raise UsageError(f"unknown confidence {confidence!r}")
    now = utc_now()
    finding: dict[str, Any] = {
        "id": finding_id,
        "fingerprint": fingerprint,
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "status": "suspected",
        "scope_id": scope_id,
        "revision": revision,
        "source": {
            "tool": source_tool,
            "rule_id": source_rule_id,
            "severity_raw": scanner_severity_raw,
            "reference": tool_reference or {},
        },
        "locations": locations,
        "prerequisites": _clean_list(prerequisites, "prerequisites"),
        "impact": bounded_text(redact_untrusted(impact), 2000) if impact else "",
        "reproduction": _clean_list(reproduction, "reproduction"),
        "remediation": bounded_text(redact_untrusted(remediation), 2000) if remediation else "",
        "limitations": _clean_list(limitations, "limitations"),
        "evidence": list(evidence or []),
        "verification_runs": [],
        "fix": None,
        "history": [
            {
                "at": now,
                "from": None,
                "to": "suspected",
                "actor": "import",
                "reason": "Imported from scanner output; not yet verified.",
                "evidence_ids": [],
                "verification_id": None,
                "fix_id": None,
            }
        ],
        "created_at": now,
        "updated_at": now,
    }
    return finding


def evidence_reference(
    *,
    evidence_id: str,
    kind: str,
    summary: str,
    path: str | None = None,
    sha256: str | None = None,
    redacted: bool = True,
    actor: str = "reviewer",
) -> dict[str, Any]:
    """A redacted pointer to support, never a copy of a credential."""
    cleaned_summary = bounded_text(redact_untrusted(summary, escape_markdown=False), 2000)
    if redact_untrusted(summary) != summary:
        redacted = True
    return {
        "id": evidence_id,
        "kind": kind,
        "summary": cleaned_summary,
        "path": path,
        "sha256": sha256,
        "redacted": redacted,
        "recorded_at": utc_now(),
        "recorded_by": bounded_text(redact_untrusted(actor), 64),
    }


def verification_run(
    *,
    run_id: str,
    check: str,
    outcome: str,
    detail: str,
    command: str | None = None,
    actor: str = "reviewer",
) -> dict[str, Any]:
    """One recorded verification attempt. Only ``passed`` can ever count."""
    if outcome not in VERIFY_OUTCOMES:
        raise UsageError(f"verification outcome must be one of {', '.join(VERIFY_OUTCOMES)}")
    return {
        "id": run_id,
        "check": bounded_text(redact_untrusted(check), 200),
        "outcome": outcome,
        "counts_as_passed": outcome == "passed",
        "detail": bounded_text(redact_untrusted(detail), 2000),
        "command": bounded_text(redact_untrusted(command), 500) if command else None,
        "at": utc_now(),
        "actor": bounded_text(redact_untrusted(actor), 64),
    }


def passing_runs(finding: dict[str, Any]) -> list[dict[str, Any]]:
    """Verification runs that genuinely passed (never failed/skipped/unavailable)."""
    return [
        run
        for run in finding.get("verification_runs", [])
        if run.get("outcome") == "passed" and run.get("counts_as_passed") is True
    ]


def transition(
    finding: dict[str, Any],
    target: str,
    *,
    actor: str,
    reason: str,
    fix: dict[str, Any] | None = None,
    verification_id: str | None = None,
) -> dict[str, Any]:
    """Apply a status change or raise; the history entry is appended on success."""
    if target not in STATUSES:
        raise UsageError(f"unknown status {target!r}")
    current = finding["status"]
    reason_text = (reason or "").strip()
    if not reason_text:
        raise PolicyError("a recorded reason is required for every status change")
    allowed = ALLOWED_TRANSITIONS.get(current, ())
    if target not in allowed:
        raise TransitionError(
            f"status transition {current} -> {target} is not allowed "
            f"(allowed from {current}: {', '.join(allowed) or 'none'})"
        )
    evidence_ids = [item["id"] for item in finding.get("evidence", [])]
    if target in EVIDENCE_REQUIRED and not evidence_ids:
        raise PolicyError(
            "confirming a finding requires at least one recorded evidence reference"
        )
    if target in FIX_REQUIRED:
        if not finding.get("fix"):
            raise PolicyError("retesting requires a linked fix reference")
        run = _select_run(finding, verification_id)
        if run is None or run.get("outcome") != "passed":
            raise PolicyError(
                "retesting requires a verification run with outcome 'passed'; "
                "failed, skipped and unavailable runs never count"
            )
    if target == "rejected" and len(reason_text) < 10:
        raise PolicyError("rejecting a finding requires a reason of at least 10 characters")
    for control in ("\x00",):
        if control in reason_text:
            raise UsageError("reason contains a NUL byte")
    entry = {
        "at": utc_now(),
        "from": current,
        "to": target,
        "actor": bounded_text(redact_untrusted(actor), 64),
        "reason": bounded_text(redact_untrusted(reason_text), 2000),
        "evidence_ids": evidence_ids,
        "verification_id": verification_id if target in FIX_REQUIRED else None,
        "fix_id": (fix or {}).get("id"),
    }
    finding["status"] = target
    finding["updated_at"] = entry["at"]
    if fix:
        finding["fix"] = fix
    finding.setdefault("history", []).append(entry)
    if len(finding["history"]) > MAX_HISTORY:
        del finding["history"][0 : len(finding["history"]) - MAX_HISTORY]
    return entry


def _select_run(finding: dict[str, Any], verification_id: str | None) -> dict[str, Any] | None:
    runs = finding.get("verification_runs", [])
    if verification_id:
        for run in runs:
            if run.get("id") == verification_id:
                return run
        return None
    passed = passing_runs(finding)
    return passed[-1] if passed else None


def add_verification(finding: dict[str, Any], run: dict[str, Any]) -> None:
    """Attach a verification run (never changes status by itself)."""
    runs = finding.setdefault("verification_runs", [])
    if any(existing.get("id") == run.get("id") for existing in runs):
        raise UsageError(f"verification id {run.get('id')} already exists for this finding")
    runs.append(run)
    finding["updated_at"] = run["at"]


def add_evidence(finding: dict[str, Any], evidence: dict[str, Any]) -> None:
    """Attach an evidence reference (never changes status by itself)."""
    items = finding.setdefault("evidence", [])
    if any(existing.get("id") == evidence.get("id") for existing in items):
        raise UsageError(f"evidence id {evidence.get('id')} already exists for this finding")
    items.append(evidence)
    finding["updated_at"] = evidence["recorded_at"]


def check_state_line(name: str, state: str, detail: str) -> dict[str, str]:
    """A review check outcome; only ``completed`` belongs in a passed count."""
    if state not in CHECK_STATES:
        raise UsageError(f"check state must be one of {', '.join(CHECK_STATES)}")
    return {"name": name, "state": state, "detail": bounded_text(redact_untrusted(detail), 1000)}


def summarise_statuses(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {status: 0 for status in STATUSES}
    for finding in findings:
        status = finding.get("status", "suspected")
        counts[status] = counts.get(status, 0) + 1
    return counts
