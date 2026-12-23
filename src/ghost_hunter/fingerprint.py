"""Deterministic finding identity.

The fingerprint is a SHA-256 over a canonical JSON list of stable inputs only:

    ["ghost-hunter-fingerprint-v1", scope_id, source_tool, rule_id,
     path, start_line, start_col, end_line, end_col]

Never included: timestamps, import order, scanner prose, severity, confidence,
status, random ids, or the current revision. Consequences (documented, not
promised as more than they are):

* Reimporting the same finding yields the same fingerprint, so it is deduplicated.
* Import order never changes identity.
* The same rule at the same location in a different repository scope differs.
* Moving a finding to another line yields a new fingerprint: v0.1 does **not**
  do cross-revision semantic matching.
* The scope is identified by its resolved folder path, so the same repository
  cloned to another folder is another scope.
"""

from __future__ import annotations

import hashlib

from . import FINGERPRINT_VERSION
from .util import canonical_json


def scope_id_for(scope_root: str) -> str:
    """Stable id for a canonicalised repository scope root path."""
    digest = hashlib.sha256(scope_root.encode("utf-8", "surrogateescape")).hexdigest()
    return "scope_" + digest[:16]


def fingerprint_for(
    *,
    scope_id: str,
    source_tool: str,
    rule_id: str,
    path: str,
    start_line: int,
    start_col: int,
    end_line: int,
    end_col: int,
) -> str:
    """Return ``fp1_<32 hex>`` for one location of one rule in one scope."""
    payload = [
        FINGERPRINT_VERSION,
        scope_id,
        source_tool,
        rule_id,
        path,
        int(start_line),
        int(start_col),
        int(end_line),
        int(end_col),
    ]
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8", "surrogatepass")).hexdigest()
    return "fp1_" + digest[:32]


def finding_id_for(fingerprint: str) -> str:
    """Human-usable finding id derived from the fingerprint (not random)."""
    return "GH-" + fingerprint.split("_", 1)[-1][:12].upper()
