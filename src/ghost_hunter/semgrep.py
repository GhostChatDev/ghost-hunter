"""Semgrep JSON import (``semgrep --json``), no Semgrep installation needed.

The importer accepts the JSON document only. It never runs Semgrep, never
resolves a rule over the network, and never copies the matched source lines
(``extra.lines``) into the workspace.

Untrusted-input rules applied here:

* The document is parsed with a duplicate-key check and a size limit.
* Every string is bounded, control-stripped and secret-redacted before storage.
* ``path`` values are normalised to repository-relative POSIX paths; absolute
  paths, ``..`` segments and control characters reject the individual result
  (recorded in ``rejected``), never the whole import.
* Scanner severity is mapped to Ghost Hunter severity; scanner
  ``metadata.confidence`` is mapped to Ghost Hunter confidence. The two fields
  are never derived from one another.
* Every imported finding starts as ``suspected`` (see ``finding.new_finding``).
* The scanner's own rule id, severity string, message and location are kept in
  ``source`` so the original tool reference survives normalisation.

Reference schema: Semgrep's documented ``--json`` output (``results[]`` with
``check_id``, ``path``, ``start``/``end`` line+col, ``extra.severity``,
``extra.message``, ``extra.metadata``). Unknown extra fields are ignored.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from . import SEVERITIES
from .config import Config
from .errors import UsageError
from .finding import new_finding
from .fingerprint import finding_id_for, fingerprint_for
from .paths import normalize_repo_path
from .redact import redact_untrusted
from .util import bounded_text, int_in_range

SOURCE_TOOL = "semgrep"

#: Semgrep severity strings -> Ghost Hunter severity.
SEMGREP_SEVERITY: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "info": "low",
    "inventory": "info",
    "experiment": "unknown",
}

#: Semgrep ``metadata.confidence`` -> Ghost Hunter confidence.
SEMGREP_CONFIDENCE: dict[str, str] = {
    "high": "high",
    "medium": "medium",
    "low": "low",
}

MAX_MESSAGE_CHARS = 600


@dataclass
class ImportResult:
    """Outcome of one import: normalised findings plus what was refused."""

    findings: list[dict[str, Any]] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    tool_version: str | None = None
    source_sha256: str | None = None
    results_in_document: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_tool": SOURCE_TOOL,
            "tool_version": self.tool_version,
            "source_sha256": self.source_sha256,
            "results_in_document": self.results_in_document,
            "imported": len(self.findings),
            "duplicates": len(self.duplicates),
            "duplicate_fingerprints": list(self.duplicates),
            "rejected": list(self.rejected),
            "warnings": list(self.warnings),
        }


@dataclass
class _Result:
    """The few fields of one Semgrep result Ghost Hunter keeps."""

    rule_id: str
    path: str
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    severity_raw: str
    severity: str
    confidence: str
    message: str
    category: str
    metadata: dict[str, Any]


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise UsageError(f"import document has a duplicate JSON key: {key[:40]}")
        seen[key] = value
    return seen


def parse_document(data: bytes) -> dict[str, Any]:
    """Parse the raw bytes of a Semgrep JSON report (bounded by the caller)."""
    if not data.strip():
        raise UsageError("import file is empty")
    if b"\x00" in data:
        raise UsageError("import file is binary, not Semgrep JSON")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError("import file is not valid UTF-8") from exc
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise UsageError(
            f"import file is not valid JSON (line {exc.lineno}, column {exc.colno})"
        ) from exc
    if not isinstance(document, dict):
        raise UsageError("Semgrep JSON must be an object with a 'results' list")
    if "results" not in document:
        raise UsageError("Semgrep JSON has no 'results' key")
    if not isinstance(document["results"], list):
        raise UsageError("Semgrep JSON 'results' must be a list")
    if "version" in document and not isinstance(document["version"], str):
        raise UsageError("Semgrep JSON 'version' must be a string when present")
    return document


def _severity_for(raw: str, default: str) -> str:
    value = SEMGREP_SEVERITY.get(raw)
    if value is None or value not in SEVERITIES:
        return default if default in SEVERITIES else "unknown"
    return value


def _confidence_for(metadata: dict[str, Any]) -> str:
    raw = metadata.get("confidence")
    if not isinstance(raw, str):
        return "unknown"
    return SEMGREP_CONFIDENCE.get(raw.strip().lower(), "unknown")


def _category_for(metadata: dict[str, Any]) -> str:
    raw = metadata.get("category")
    if isinstance(raw, str) and raw.strip():
        return bounded_text(redact_untrusted(raw.strip().lower()), 60)
    return "uncategorised"


def _position(block: Any, name: str) -> tuple[int, int]:
    if not isinstance(block, dict):
        raise UsageError(f"result is missing a '{name}' object")
    line = int_in_range(block.get("line"), f"{name}.line", 1, 5_000_000)
    col = int_in_range(block.get("col", 1), f"{name}.col", 1, 5_000_000)
    return line, col


def _one_result(raw: Any, index: int, config: Config) -> _Result:
    """Validate and normalise one result; raises UsageError naming the index."""
    if not isinstance(raw, dict):
        raise UsageError(f"result {index} is not a JSON object")
    rule_id = raw.get("check_id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise UsageError(f"result {index} has no 'check_id' string")
    path_raw = raw.get("path")
    if not isinstance(path_raw, str) or not path_raw.strip():
        raise UsageError(f"result {index} has no 'path' string")
    path = normalize_repo_path(path_raw.strip())
    start_line, start_col = _position(raw.get("start"), "start")
    end_line, end_col = _position(raw.get("end"), "end")
    if end_line < start_line or (end_line == start_line and end_col < start_col):
        raise UsageError(f"result {index} has an end position before its start position")
    extra = raw.get("extra")
    if extra is None:
        extra = {}
    if not isinstance(extra, dict):
        raise UsageError(f"result {index} 'extra' must be an object")
    severity_raw = extra.get("severity")
    if not isinstance(severity_raw, str) or not severity_raw.strip():
        severity_raw = "unknown"
    severity_raw = severity_raw.strip().upper()[:32]
    metadata = extra.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    message = extra.get("message")
    if not isinstance(message, str) or not message.strip():
        message = rule_id
    title = redact_untrusted(bounded_text(message.strip(), MAX_MESSAGE_CHARS))
    return _Result(
        rule_id=bounded_text(redact_untrusted(rule_id.strip()), 200),
        path=path,
        start_line=start_line,
        start_col=start_col,
        end_line=end_line,
        end_col=end_col,
        severity_raw=severity_raw,
        severity=_severity_for(severity_raw.lower(), config.default_severity),
        confidence=_confidence_for(metadata),
        message=title,
        category=_category_for(metadata),
        metadata=metadata,
    )


def _impact(result: _Result) -> str:
    """Potential impact text from scanner metadata, clearly labelled as unverified."""
    for key in ("impact", "likelihood"):
        value = result.metadata.get(key)
        if isinstance(value, str) and value.strip():
            label = "scanner-reported impact" if key == "impact" else "scanner-reported likelihood"
            return bounded_text(
                f"{label} ({result.severity_raw}): {redact_untrusted(value.strip())}", 2000
            )
    return ""


def _references(result: _Result, document_version: str | None) -> dict[str, Any]:
    """The original tool reference, kept verbatim enough to re-find the result."""
    refs: dict[str, Any] = {
        "tool": SOURCE_TOOL,
        "tool_version": document_version,
        "rule_id": result.rule_id,
        "severity_raw": result.severity_raw,
        "message": result.message,
        "position": {
            "start": {"line": result.start_line, "col": result.start_col},
            "end": {"line": result.end_line, "col": result.end_col},
        },
    }
    for key in ("category", "cwe", "owasp", "references"):
        if key in result.metadata:
            value = result.metadata[key]
            if isinstance(value, (str, list, int, float)):
                refs[key] = json.loads(
                    bounded_text(
                        redact_untrusted(json.dumps(value, ensure_ascii=False)), 1000
                    )
                )
    return refs


def import_semgrep(
    data: bytes,
    *,
    config: Config,
    scope_id: str,
    revision: str | None = None,
    source_sha256: str | None = None,
    existing: dict[str, dict[str, Any]] | None = None,
) -> ImportResult:
    """Normalise a Semgrep JSON document into ``suspected`` findings.

    ``existing`` maps fingerprint -> stored finding, used so a re-import of the
    same report adds nothing. Deduplication is by fingerprint only, so it is
    independent of import order and of how often the file is imported.
    """
    if len(data) > config.max_import_bytes:
        raise UsageError(
            f"import file exceeds max_import_bytes ({config.max_import_bytes}); "
            "raise the limit in the workspace configuration if this is intended"
        )
    document = parse_document(data)
    raw_results = document["results"]
    if len(raw_results) > config.max_results:
        raise UsageError(
            f"import has {len(raw_results)} results, above max_results ({config.max_results})"
        )
    version = document.get("version") if isinstance(document.get("version"), str) else None
    outcome = ImportResult(
        tool_version=version, source_sha256=source_sha256, results_in_document=len(raw_results)
    )
    seen: dict[str, dict[str, Any]] = dict(existing or {})
    for index, raw in enumerate(raw_results):
        try:
            result = _one_result(raw, index, config)
        except UsageError as exc:
            outcome.rejected.append({"result": str(index), "reason": exc.message})
            continue
        fingerprint = fingerprint_for(
            scope_id=scope_id,
            source_tool=SOURCE_TOOL,
            rule_id=result.rule_id,
            path=result.path,
            start_line=result.start_line,
            start_col=result.start_col,
            end_line=result.end_line,
            end_col=result.end_col,
        )
        if fingerprint in seen:
            if fingerprint not in outcome.duplicates:
                outcome.duplicates.append(fingerprint)
            continue
        finding = new_finding(
            fingerprint=fingerprint,
            finding_id=finding_id_for(fingerprint),
            scope_id=scope_id,
            source_tool=SOURCE_TOOL,
            source_rule_id=result.rule_id,
            title=result.message,
            category=result.category,
            severity=result.severity,
            confidence=result.confidence,
            revision=revision,
            locations=[
                {
                    "path": result.path,
                    "start_line": result.start_line,
                    "start_col": result.start_col,
                    "end_line": result.end_line,
                    "end_col": result.end_col,
                }
            ],
            impact=_impact(result),
            scanner_severity_raw=result.severity_raw,
            tool_reference=_references(result, version),
            limitations=[
                "Imported from scanner output; the scanner's claim has not been verified "
                "by a Ghost Hunter reviewer.",
                "Severity is the scanner's mapped severity, not a reproduced result.",
            ],
        )
        seen[fingerprint] = finding
        outcome.findings.append(finding)
    if outcome.rejected:
        outcome.warnings.append(
            f"{len(outcome.rejected)} result(s) were rejected as unusable or unsafe; "
            "see the rejected list for the reason of each."
        )
    return outcome
