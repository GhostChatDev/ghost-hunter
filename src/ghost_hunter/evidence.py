"""Evidence, verification and status changes for one stored finding.

This module is the only place the CLI is allowed to mutate a finding's
lifecycle. It keeps three guarantees:

* evidence is a *redacted reference* (a bounded, sanitised copy or a note),
  never a raw credential;
* every verification run records its real outcome, and only ``passed`` can
  ever count for a retest;
* every status change arrives through :func:`ghost_hunter.finding.transition`,
  so the transition matrix and its requirements cannot be bypassed by the CLI.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .config import EVIDENCE_DIRNAME
from .errors import PolicyError, UsageError
from .finding import (
    add_evidence,
    add_verification,
    evidence_reference,
    passing_runs,
    transition,
    verification_run,
)
from .fingerprint import safe_slug
from .paths import read_bounded_bytes
from .redact import redact_untrusted
from .store import Workspace
from .util import bounded_text, utc_now

#: Evidence kinds a reviewer may record in v0.1. Nothing else is accepted.
EVIDENCE_KINDS = ("note", "file", "reference")

#: Verification outcomes that can be recorded (only ``passed`` can count).
VERIFY_OUTCOMES = ("passed", "failed", "skipped", "unavailable")

MAX_SUMMARY_CHARS = 2000


def _next_id(prefix: str, existing: list[dict[str, Any]]) -> str:
    highest = 0
    for item in existing:
        raw = str(item.get("id", ""))
        if raw.startswith(prefix + "-"):
            tail = raw[len(prefix) + 1 :]
            if tail.isdigit():
                highest = max(highest, int(tail))
    return f"{prefix}-{highest + 1:04d}"


def _store_evidence_copy(workspace: Workspace, source: Path, evidence_id: str) -> tuple[Path, str, int]:
    """Copy a reviewer-supplied text file into the workspace, redacted.

    Returns ``(stored_path, sha256_of_original, redacted_bytes)``. The stored
    copy is what a report may reference; the original is never linked to and
    never modified.
    """
    limit = workspace.config.max_evidence_bytes
    data = read_bounded_bytes(source, limit)
    if b"\x00" in data:
        raise PolicyError("evidence file looks binary; only UTF-8 text evidence is accepted")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError("evidence file is not valid UTF-8 text") from exc
    cleaned = bounded_text(redact_untrusted(text), MAX_SUMMARY_CHARS * 8)
    digest = hashlib.sha256(data).hexdigest()
    workspace.evidence_dir.mkdir(parents=True, exist_ok=True)
    name = safe_slug(evidence_id) + "-" + safe_slug(source.name, 40) + ".redacted.txt"
    target = workspace.managed_path(EVIDENCE_DIRNAME, name)
    target.write_text(
        "Ghost Hunter redacted evidence copy\n"
        f"evidence id: {evidence_id}\n"
        f"source file name: {bounded_text(source.name, 120)}\n"
        f"sha256 of original: {digest}\n"
        "This copy has credentials replaced and is safe to attach to a report.\n"
        "---\n"
        f"{cleaned}\n",
        encoding="utf-8",
    )
    return target, digest, len(cleaned.encode("utf-8"))


def record_evidence(
    workspace: Workspace,
    finding: dict[str, Any],
    *,
    kind: str,
    summary: str,
    source: Path | None = None,
    actor: str,
) -> dict[str, Any]:
    """Record one evidence reference on ``finding`` and persist the workspace."""
    if kind not in EVIDENCE_KINDS:
        raise UsageError(f"evidence kind must be one of {', '.join(EVIDENCE_KINDS)}")
    text = (summary or "").strip()
    if len(text) < 10:
        raise PolicyError("evidence needs a summary of at least 10 characters")
    if len(text) > MAX_SUMMARY_CHARS:
        raise UsageError(f"evidence summary is longer than {MAX_SUMMARY_CHARS} characters")
    if kind in ("file", "reference") and source is None:
        raise UsageError(f"--file is required for evidence kind '{kind}'")
    if kind == "note" and source is not None:
        raise UsageError("evidence kind 'note' does not take --file; use --kind file")

    evidence_id = _next_id("EV", finding.get("evidence", []))
    stored: str | None = None
    digest: str | None = None
    if source is not None:
        target, digest, size = _store_evidence_copy(workspace, source, evidence_id)
        stored = str(Path(EVIDENCE_DIRNAME) / target.name)
        summary = f"{text} (redacted copy stored, {size} bytes)"

    reference = evidence_reference(
        evidence_id=evidence_id,
        kind=kind,
        summary=summary,
        path=stored or (bounded_text(source.name, 200) if source else None),
        sha256=digest,
        redacted=True,
        actor=actor,
    )
    add_evidence(finding, reference)
    workspace.record_audit(
        "evidence.recorded",
        {"finding": finding["id"], "evidence": evidence_id, "kind": kind},
    )
    return reference


def record_verification(
    workspace: Workspace,
    finding: dict[str, Any],
    *,
    check: str,
    outcome: str,
    detail: str,
    command: str | None,
    actor: str,
) -> dict[str, Any]:
    """Record one verification attempt; the outcome is stored as reported."""
    if outcome not in VERIFY_OUTCOMES:
        raise UsageError(f"verification outcome must be one of {', '.join(VERIFY_OUTCOMES)}")
    if len((check or "").strip()) < 3:
        raise PolicyError("a verification needs a check name of at least 3 characters")
    if len((detail or "").strip()) < 3:
        raise PolicyError("a verification needs a detail line saying what was observed")
    run_id = _next_id("VR", finding.get("verification_runs", []))
    run = verification_run(
        run_id=run_id,
        check=check,
        outcome=outcome,
        detail=detail,
        command=command,
        actor=actor,
    )
    add_verification(finding, run)
    workspace.record_audit(
        "verification.recorded",
        {"finding": finding["id"], "verification": run_id, "outcome": outcome},
    )
    return run


def change_status(
    workspace: Workspace,
    finding: dict[str, Any],
    *,
    target: str,
    reason: str,
    actor: str,
    verification_id: str | None = None,
    fix_summary: str | None = None,
    fix_reference: str | None = None,
) -> dict[str, Any]:
    """Apply a status change, checking the lifecycle rules in ``finding.py``."""
    fix: dict[str, Any] | None = None
    if target == "fixed":
        summary = (fix_summary or "").strip()
        if len(summary) < 10:
            raise PolicyError(
                "marking a finding fixed requires --fix-summary (at least 10 characters)"
            )
        fix = {
            "id": _next_id("FX", [finding.get("fix")] if finding.get("fix") else []),
            "summary": bounded_text(redact_untrusted(summary), 2000),
            "reference": bounded_text(redact_untrusted(fix_reference), 300)
            if fix_reference
            else None,
            "at": utc_now(),
        }
    entry = transition(
        finding,
        target,
        actor=actor,
        reason=reason,
        fix=fix,
        verification_id=verification_id,
    )
    workspace.record_audit(
        "finding.status",
        {
            "finding": finding["id"],
            "from": entry["from"],
            "to": entry["to"],
            "reason": entry["reason"],
        },
    )
    if target == "retested":
        passed = passing_runs(finding)
        entry = dict(entry)
        entry["counted_verification_id"] = passed[-1]["id"] if passed else None
    return entry


def redact_unreserved(value: str | None) -> str:
    """Small helper so a fix reference goes through the same redaction."""
    return redact_unreserved_text(value)


def redact_unreserved_text(value: str | None) -> str:
    return redact_untrusted(value or "", escape_markdown=False)
