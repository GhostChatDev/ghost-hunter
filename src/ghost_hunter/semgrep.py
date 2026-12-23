"""Import a Semgrep JSON report (``semgrep scan --json``). Semgrep isn't needed.

The report is untrusted. It is parsed strictly, every result is validated
before anything is added, and one invalid result refuses the whole file: a
partly imported report would look complete. Errors name the result's number,
never its text. Matched source lines (``extra.lines``), the full report and the
text of scanner errors are not kept.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .config import Config
from .errors import UsageError
from .finding import insert_finding, new_finding
from .paths import normalize_repo_path
from .redact import clean_line
from .store import Workspace
from .util import int_in_range, strict_json, utc_now

TOOL = "semgrep"

#: Both of Semgrep's scales. Anything else becomes the configured default.
SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "INVENTORY": "info",
}
CONFIDENCE_MAP: dict[str, str] = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

MAX_POSITION = 10_000_000
MAX_REFERENCES = 10


def _strings(value: Any, limit: int = 300) -> list[str]:
    """A string or list of strings as a short cleaned list; other types are ignored."""
    values = value if isinstance(value, list) else [value]
    return [clean_line(v, limit) for v in values if isinstance(v, str) and v.strip()][:MAX_REFERENCES]


def _position(raw: Any, where: str) -> tuple[int, int]:
    if not isinstance(raw, dict):
        raise UsageError(f"{where} must be an object with line and col")
    return (
        int_in_range(raw.get("line"), f"{where}.line", 1, MAX_POSITION),
        int_in_range(raw.get("col"), f"{where}.col", 1, MAX_POSITION),
    )


def _label(value: Any) -> str | None:
    return clean_line(value, 40) if isinstance(value, str) and value.strip() else None


def _finding(raw: Any, scope_id: str, config: Config, revision: str | None) -> dict[str, Any]:
    """Validate one result and turn it into a new ``suspected`` finding."""
    if not isinstance(raw, dict):
        raise UsageError("must be an object")
    rule = raw.get("check_id")
    if not isinstance(rule, str) or not rule.strip() or len(rule) > 500:
        raise UsageError("check_id must be a nonempty string of at most 500 characters")
    path = normalize_repo_path(raw.get("path"))  # type: ignore[arg-type]
    start, end = _position(raw.get("start"), "start"), _position(raw.get("end"), "end")
    if end < start:
        raise UsageError("end is before start")
    extra = raw.get("extra", {})
    if not isinstance(extra, dict):
        raise UsageError("extra must be an object")
    metadata = extra.get("metadata", {})
    if not isinstance(metadata, dict):
        raise UsageError("extra.metadata must be an object")
    message = extra.get("message")
    if message is not None and not isinstance(message, str):
        raise UsageError("extra.message must be a string")
    severity, confidence = _label(extra.get("severity")), _label(metadata.get("confidence"))
    return new_finding(
        scope_id=scope_id,
        tool=TOOL,
        rule_id=rule.strip(),
        path=path,
        start=start,
        end=end,
        title=rule.strip().rsplit(".", 1)[-1],
        description=message or "The scanner gave no message.",
        category=str(metadata.get("category") or "unknown"),
        severity=SEVERITY_MAP.get((severity or "").upper(), config.default_severity),
        confidence=CONFIDENCE_MAP.get((confidence or "").upper(), "unknown"),
        revision=revision,
        source={
            "severity_label": severity,
            "confidence_label": confidence,
            "cwe": _strings(metadata.get("cwe")),
            "owasp": _strings(metadata.get("owasp")),
            "references": _strings(metadata.get("references")),
        },
        limitation="Reported by a scanner. Nobody has checked it until the status says so.",
    )


def _scan_check(document: dict[str, Any]) -> tuple[str, str]:
    """What the report says about its own scan. An import can't make it complete."""
    if "errors" not in document:
        return "unavailable", "The report does not say whether the scan met errors."
    errors = document["errors"]
    if not isinstance(errors, list):
        raise UsageError("Semgrep report: errors must be a list")
    paths = document.get("paths")
    skipped = paths.get("skipped") if isinstance(paths, dict) else None
    notes = []
    if errors:
        notes.append(f"{len(errors)} scan error(s) reported")
    for key, value in (("skipped file(s)", skipped), ("skipped rule(s)", document.get("skipped_rules"))):
        if isinstance(value, list) and value:
            notes.append(f"{len(value)} {key} reported")
    if errors:
        return "failed", "; ".join(notes) + ". Parts of the code were not covered."
    if notes:
        return "completed", "; ".join(notes) + ", so coverage has gaps."
    return "completed", "The report lists no scan errors."


def import_report(ws: Workspace, scope: dict[str, Any], data: bytes, revision: str | None) -> dict[str, Any]:
    """Validate the whole report, then add it. Existing findings are never changed."""
    try:
        document = strict_json(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise UsageError("the report is not valid UTF-8") from exc
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise UsageError("not a Semgrep report: it needs an object with a results list")
    results = document["results"]
    if len(results) > ws.config.max_results:
        raise UsageError(f"the report has {len(results)} results; the limit is {ws.config.max_results}")
    scan_state, scan_detail = _scan_check(document)

    incoming: dict[str, dict[str, Any]] = {}
    for number, raw in enumerate(results, start=1):
        try:
            finding = _finding(raw, scope["scope_id"], ws.config, revision)
        except UsageError as exc:
            raise UsageError(f"nothing imported: result {number}: {exc.message}") from exc
        incoming.setdefault(finding["fingerprint"], finding)

    # Validated. From here on only additions.
    now = utc_now()
    digest = hashlib.sha256(data).hexdigest()
    record = next((item for item in scope["imports"] if item["input_sha256"] == digest), None)
    if record is None:
        record = {
            "id": ws.next_id("IM"),
            "tool": TOOL,
            "tool_version": clean_line(document["version"], 40)
            if isinstance(document.get("version"), str)
            else None,
            "input_sha256": digest,
            "revision": revision,
            "revision_note": "given with --revision" if revision else "unknown: not stated for this report",
            "results": len(results),
            "first_imported_at": now,
            "times_imported": 0,
        }
        scope["imports"].append(record)
    record["last_imported_at"] = now
    record["times_imported"] += 1

    known = {item["fingerprint"]: item for item in ws.state["findings"].values()}
    added = 0
    for fingerprint in sorted(incoming):
        finding = incoming[fingerprint]
        if fingerprint in known:
            provenance = known[fingerprint]["import_provenance"]
            if provenance["last_import"] != record["id"]:
                provenance["last_import"] = record["id"]
                provenance["imports_seen"] += 1
            continue
        finding["import_provenance"] = {
            "first_import": record["id"],
            "last_import": record["id"],
            "imports_seen": 1,
        }
        insert_finding(ws, finding, "import", f"Imported from a {TOOL} report ({record['id']}).")
        added += 1

    scope["checks"]["semgrep-import"] = {
        "state": "completed",
        "detail": f"{len(results)} result(s) read from {record['id']}.",
        "at": now,
    }
    scope["checks"]["semgrep-scan"] = {"state": scan_state, "detail": scan_detail, "at": now}
    return {
        "import_id": record["id"],
        "results": len(results),
        "added": added,
        "already_known": len(incoming) - added,
        "repeated_in_report": len(results) - len(incoming),
        "scan": {"state": scan_state, "detail": scan_detail},
    }
