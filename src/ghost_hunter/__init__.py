"""Ghost Hunter v0.1 - defensive, evidence-based repository security review.

The package never executes inspected repository code, never contacts target
networks, and treats every inspected file and every imported scanner report as
untrusted data.
"""

__version__ = "0.1.0"

#: Every persisted and exported artefact carries one of these schema versions.
CONFIG_SCHEMA_VERSION = 1
STATE_SCHEMA_VERSION = 1
REPORT_SCHEMA_VERSION = 1

#: Version of the deterministic finding fingerprint algorithm (see fingerprint.py).
FINGERPRINT_VERSION = "ghost-hunter-fingerprint-v1"

#: Exact wording required by the report contract when nothing was found.
NO_FINDINGS_SENTENCE = "No findings from the completed checks."

#: The sentence Ghost Hunter must never print.
SECURE_CLAIM = "This repository is secure."

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CONFIDENCES = ("high", "medium", "low", "unknown")
STATUSES = ("suspected", "reproduced", "confirmed", "rejected", "fixed", "retested")
CHECK_STATES = ("completed", "failed", "skipped", "unavailable")
VERIFY_OUTCOMES = ("passed", "failed", "skipped", "unavailable")
