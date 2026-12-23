"""Evidence, verification and status rules for one finding.

All changes to a finding after import go through here. The status matrix::

    suspected  -> reproduced, confirmed, rejected
    reproduced -> confirmed, rejected
    confirmed  -> fixed, rejected
    fixed      -> retested, confirmed
    retested   -> confirmed
    rejected   -> suspected

Ghost Hunter runs nothing. A verification is an outcome the reviewer saw
somewhere else and recorded here.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
from pathlib import Path
from typing import Any

from . import STATUSES, VERIFY_OUTCOMES
from .errors import OperationalError, PolicyError, TransitionError, UsageError
from .paths import read_bounded_text
from .redact import clean, clean_line
from .store import Workspace
from .util import required_text, utc_now

ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "suspected": ("reproduced", "confirmed", "rejected"),
    "reproduced": ("confirmed", "rejected"),
    "confirmed": ("fixed", "rejected"),
    "fixed": ("retested", "confirmed"),
    "retested": ("confirmed",),
    "rejected": ("suspected",),
}
EVIDENCE_REQUIRED = frozenset({"reproduced", "confirmed"})

#: What a reviewer can write into a finding. An import never fills these.
NOTE_FIELDS = ("prerequisites", "impact", "reproduction", "remediation")

VERIFICATION_SOURCE = "User-recorded verification outcome; Ghost Hunter did not run this check"
VERIFICATION_LIMIT = "The outcome, revision and relevance are the recorder's statement."

_REVISION = re.compile(r"^[0-9a-f]{7,64}$")


def parse_revision(value: str | None, field: str) -> str:
    text = (value or "").strip().lower()
    if not _REVISION.match(text):
        raise UsageError(f"{field} must be a commit id: 7 to 64 hexadecimal characters")
    return text


def same_revision(left: str, right: str) -> bool:
    """Equal, or one is the short form (7 characters or more) of the other."""
    return left.startswith(right) or right.startswith(left)


def add_evidence(ws: Workspace, finding: dict[str, Any], source: Path, reason: str) -> dict[str, Any]:
    """Store a sanitised copy of a text file and link it to the finding."""
    why = required_text(reason, "--reason")
    text = clean(read_bounded_text(source, ws.config.max_evidence_bytes))
    if not text.strip():
        raise UsageError("the evidence file is empty")
    data = text.encode("utf-8")
    evidence_id = ws.next_id("EV")
    record = {
        "id": evidence_id,
        "finding_id": finding["id"],
        "reason": why,
        "file": f"evidence/{evidence_id}.txt",
        # Of the stored text: a digest of the original could confirm a guessed secret.
        "stored_sha256": hashlib.sha256(data).hexdigest(),
        "stored_bytes": len(data),
        "recorded_at": utc_now(),
        "recorded_by": clean_line(ws.config.actor, 64),
        "sequence": ws.next_sequence(),
    }
    target = ws.evidence_path(evidence_id)
    # A file with this id is left over from a run that died before saving: no record names it.
    with contextlib.suppress(FileNotFoundError):
        target.unlink()
    try:
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except OSError as exc:
        raise OperationalError("cannot store the evidence in the workspace") from exc
    finding["evidence"].append(record)
    finding["updated_at"] = record["recorded_at"]
    return record


def _linked_evidence(finding: dict[str, Any], evidence_ids: list[str] | None) -> list[str]:
    known = {item["id"] for item in finding["evidence"]}
    wanted = list(dict.fromkeys(item.strip().upper() for item in evidence_ids or []))
    if any(item not in known for item in wanted):
        raise PolicyError("an --evidence-id does not belong to this finding")
    return wanted


def add_note(ws: Workspace, finding: dict[str, Any], field: str, text: str) -> dict[str, Any]:
    """Set one assessment field. The finding shows the latest; all are kept in ``notes``."""
    if field not in NOTE_FIELDS:
        raise UsageError(f"--field must be one of {', '.join(NOTE_FIELDS)}")
    record = {
        "finding_id": finding["id"],
        "field": field,
        "text": required_text(text, "--text"),
        "recorded_at": utc_now(),
        "recorded_by": clean_line(ws.config.actor, 64),
        "sequence": ws.next_sequence(),
    }
    finding["notes"].append(record)
    finding[field] = record["text"]
    finding["updated_at"] = record["recorded_at"]
    return record


def add_verification(
    ws: Workspace,
    finding: dict[str, Any],
    *,
    check_id: str,
    outcome: str,
    revision: str,
    evidence_ids: list[str] | None,
    reason: str,
) -> dict[str, Any]:
    """Record an outcome from outside. Never changes the status by itself."""
    if outcome not in VERIFY_OUTCOMES:
        raise UsageError(f"--outcome must be one of {', '.join(VERIFY_OUTCOMES)}")
    linked = _linked_evidence(finding, evidence_ids)
    if outcome in ("passed", "failed") and not linked:
        raise PolicyError(f"a {outcome} verification needs --evidence-id showing the result")
    record = {
        "finding_id": finding["id"],
        "check_id": required_text(check_id, "--check-id", 200),
        "outcome": outcome,
        "revision": parse_revision(revision, "--revision"),
        "evidence_ids": linked,
        "reason": required_text(reason, "--reason"),
        "source": VERIFICATION_SOURCE,
        "limitations": [VERIFICATION_LIMIT],
        "recorded_at": utc_now(),
        "recorded_by": clean_line(ws.config.actor, 64),
        "sequence": ws.next_sequence(),
        "id": ws.next_id("VR"),
    }
    finding["verifications"].append(record)
    finding["updated_at"] = record["recorded_at"]
    return record


def _new_fix(ws: Workspace, fix_ref: str | None, fix_revision: str | None) -> dict[str, Any]:
    reference = clean_line(fix_ref or "", 500)
    if not reference:
        raise PolicyError("status fixed needs --fix-ref (a commit, pull request or change id)")
    if fix_revision is None:
        # A commit id as the reference already says which revision has the fix.
        if not _REVISION.match(reference.lower()):
            raise PolicyError(
                "add --fix-revision COMMIT: a retest has to name the revision that has the fix"
            )
        fix_revision = reference
    return {
        "reference": reference,
        "revision": parse_revision(fix_revision, "--fix-revision"),
        "recorded_at": utc_now(),
        "sequence": ws.next_sequence(),
        "id": ws.next_id("FX"),
    }


def _passing_retest(finding: dict[str, Any], verification_id: str | None) -> dict[str, Any]:
    if not finding["fixes"]:
        raise PolicyError("status retested needs a linked fix")
    if not verification_id:
        raise PolicyError("status retested needs --verification-id")
    wanted = verification_id.strip().upper()
    run = next((item for item in finding["verifications"] if item["id"] == wanted), None)
    if run is None:
        raise PolicyError("the --verification-id does not belong to this finding")
    if run["outcome"] != "passed":
        raise PolicyError(f"a {run['outcome']} verification never counts as a passed retest")
    fix = finding["fixes"][-1]
    if run["sequence"] < fix["sequence"]:
        raise PolicyError("that verification was recorded before the latest fix; record a new one")
    if not same_revision(run["revision"], fix["revision"]):
        raise PolicyError("that verification is for another revision than the fix")
    return run


def change_status(
    ws: Workspace,
    finding: dict[str, Any],
    target: str,
    *,
    reason: str,
    evidence_ids: list[str] | None = None,
    fix_ref: str | None = None,
    fix_revision: str | None = None,
    verification_id: str | None = None,
) -> dict[str, Any]:
    """Apply one transition or raise; nothing is changed when it raises."""
    if target not in STATUSES:
        raise UsageError(f"--status must be one of {', '.join(STATUSES)}")
    why = required_text(reason, "--reason")
    current = finding["status"]
    allowed = ALLOWED_TRANSITIONS[current]
    if target not in allowed:
        raise TransitionError(f"{current} -> {target} is not allowed (from {current}: {', '.join(allowed)})")
    linked = _linked_evidence(finding, evidence_ids)
    if target in EVIDENCE_REQUIRED and not linked:
        raise PolicyError(f"status {target} needs --evidence-id naming evidence of this finding")
    if target != "fixed" and (fix_ref is not None or fix_revision is not None):
        raise UsageError("--fix-ref and --fix-revision go with --status fixed only")
    if target != "retested" and verification_id is not None:
        raise UsageError("--verification-id goes with --status retested only")
    run = _passing_retest(finding, verification_id) if target == "retested" else None
    fix = _new_fix(ws, fix_ref, fix_revision) if target == "fixed" else None
    if fix is not None:
        finding["fixes"].append(fix)
    linked_fix = finding["fixes"][-1]["id"] if target in ("fixed", "retested") else None
    entry = {
        "from": current,
        "to": target,
        "at": utc_now(),
        "actor": clean_line(ws.config.actor, 64),
        "reason": why,
        "evidence_ids": linked,
        "fix_id": linked_fix,
        "verification_id": run["id"] if run else None,
        "sequence": ws.next_sequence(),
    }
    finding["history"].append(entry)
    finding["status"] = target
    finding["updated_at"] = entry["at"]
    return entry
