"""The ``ghost-hunter`` command line.

Results go to stdout, errors to stderr. With ``--json`` (or ``report --format
json``) stdout holds one JSON document and nothing else. Exit codes are listed
in ``errors.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from . import SEVERITIES, STATUSES, VERIFY_OUTCOMES, __version__
from .config import EVIDENCE_DIRNAME, select_workspace
from .errors import GhostHunterError, OperationalError
from .finding import add_manual
from .inventory import take_inventory
from .lifecycle import (
    NOTE_FIELDS,
    add_evidence,
    add_note,
    add_verification,
    change_status,
    parse_revision,
)
from .paths import read_bounded_bytes
from .redact import clean_line, sanitize
from .reports import build_report, render_json, render_markdown
from .semgrep import import_report
from .store import change_workspace, init_workspace, open_workspace
from .util import pretty_json


def _out(text: str) -> None:
    text = sanitize(text)  # last guard: a state file edited by hand can hold anything
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _emit(args: argparse.Namespace, data: Any, lines: list[str]) -> None:
    _out(pretty_json(data) if args.json else "\n".join(lines))


def cmd_init(args: argparse.Namespace, root: Path) -> int:
    created = init_workspace(root)
    message = "Workspace created." if created else "This workspace already exists; nothing was changed."
    _emit(args, {"created": created}, [message, "Next: ghost-hunter inventory --repo PATH"])
    return 0


def cmd_doctor(args: argparse.Namespace, root: Path) -> int:
    ws = open_workspace(root)  # validates configuration and state
    problems: list[str] = []
    for finding in ws.state["findings"].values():
        for item in finding["evidence"]:
            try:
                data = read_bounded_bytes(ws.evidence_path(item["id"]), 64 * 1024 * 1024)
            except GhostHunterError:
                problems.append(f"{item['id']}: the stored evidence is missing or unreadable")
                continue
            if hashlib.sha256(data).hexdigest() != item["stored_sha256"]:
                problems.append(f"{item['id']}: the stored evidence was changed")
    if not os.access(root, os.W_OK) or not os.access(root / EVIDENCE_DIRNAME, os.W_OK):
        problems.append("the workspace is not writable")
    scopes = {key: value["inventory"]["root"] for key, value in sorted(ws.state["scopes"].items())}
    semgrep = shutil.which("semgrep") is not None
    data = {
        "healthy": not problems,
        "problems": problems,
        "python": sys.version.split()[0],
        "version": __version__,
        "semgrep_on_path": semgrep,
        "scopes": scopes,
        "findings": len(ws.state["findings"]),
    }
    lines = [
        f"ghost-hunter {__version__}, Python {data['python']}",
        "Workspace: " + ("healthy" if not problems else f"{len(problems)} problem(s)"),
        *(f"  - {item}" for item in problems),
        f"Findings: {data['findings']}",
        *(f"Scope {key}: {value}" for key, value in scopes.items()),
        "Semgrep: " + ("found" if semgrep else "not installed (fine: only its JSON report is needed)"),
    ]
    _emit(args, data, lines)
    return 0 if not problems else OperationalError.exit_code


def cmd_inventory(args: argparse.Namespace, root: Path) -> int:
    # The walk can take a while, so it runs before the lock is taken.
    inventory = take_inventory(args.repo, open_workspace(root).config, workspace=root)
    with change_workspace(root) as ws:
        scope = ws.state["scopes"].setdefault(
            inventory["scope_id"], {"scope_id": inventory["scope_id"], "imports": [], "checks": {}}
        )
        scope["inventory"] = inventory
        at = inventory["inventoried_at"]
        full = not inventory["stopped_early"] and not inventory["coverage_gaps"]
        scope["checks"]["inventory"] = {
            "state": "completed" if not inventory["stopped_early"] else "failed",
            "detail": f"{inventory['files']} file(s) listed"
            + ("." if full else "; some content was not covered."),
            "at": at,
        }
        scope["checks"]["git-revision"] = {
            "state": "completed" if inventory["revision"] else "unavailable",
            "detail": inventory["revision_note"],
            "at": at,
        }
    skipped = ", ".join(f"{reason} {count}" for reason, count in inventory["skip_counts"].items())
    lines = [
        f"Scope {inventory['scope_id']}: {inventory['root']}",
        f"Revision: {inventory['revision'] or 'unknown'} ({inventory['revision_note']})",
        f"Files: {inventory['files']} in {inventory['directories']} folder(s)",
        "Languages: " + (", ".join(f"{k} {v}" for k, v in inventory["languages"].items()) or "none"),
        "Skipped: " + (skipped or "nothing"),
    ]
    if inventory["sensitive_names"]:
        lines.append("File names that often hold secrets: " + ", ".join(inventory["sensitive_names"][:20]))
    if inventory["stopped_early"]:
        lines.append(f"Stopped early: {inventory['stopped_early']}. The list is incomplete.")
    lines.append("No code was run. An inventory does not look for vulnerabilities.")
    _emit(args, inventory, lines)
    return 0


def cmd_import(args: argparse.Namespace, root: Path) -> int:
    revision = parse_revision(args.revision, "--revision") if args.revision else None
    with change_workspace(root) as ws:
        data = read_bounded_bytes(Path(args.input), ws.config.max_import_bytes)
        result = import_report(ws, ws.scope(args.scope), data, revision)
    lines = [
        f"{result['import_id']}: {result['added']} new finding(s), {result['already_known']} already known, "
        f"{result['repeated_in_report']} repeated in the report.",
        f"Scan {result['scan']['state']}: {result['scan']['detail']}",
        "New findings start as suspected.",
    ]
    _emit(args, result, lines)
    return 0


def _summary(finding: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "status", "severity", "confidence", "title", "locations", "scope_id", "updated_at")
    return {key: finding[key] for key in keys}


def cmd_list(args: argparse.Namespace, root: Path) -> int:
    ws = open_workspace(root)
    if args.scope:
        ws.scope(args.scope)
    found = [
        item
        for item in ws.state["findings"].values()
        if (not args.status or item["status"] == args.status)
        and (not args.severity or item["severity"] == args.severity)
        and (not args.scope or item["scope_id"] == args.scope)
    ]
    found.sort(key=lambda f: (STATUSES.index(f["status"]), SEVERITIES.index(f["severity"]), f["id"]))
    lines = [
        f"{f['id']}  {f['status']:<10} {f['severity']:<8} {f['locations'][0]['path']}:"
        f"{f['locations'][0]['start_line']}  {f['title']}"
        for f in found
    ]
    _emit(args, [_summary(f) for f in found], lines or ["No findings match."])
    return 0


def cmd_add(args: argparse.Namespace, root: Path) -> int:
    revision = parse_revision(args.revision, "--revision") if args.revision else None
    with change_workspace(root) as ws:
        finding = add_manual(
            ws,
            ws.scope(args.scope),
            guide=args.guide,
            title=args.title,
            path=args.path,
            line=args.line,
            severity=args.severity,
            revision=revision,
            reason=args.reason,
        )
    _emit(args, _summary(finding), [f"{finding['id']} added as suspected."])
    return 0


def cmd_show(args: argparse.Namespace, root: Path) -> int:
    _out(pretty_json(open_workspace(root).finding(args.finding_id)))
    return 0


def cmd_evidence(args: argparse.Namespace, root: Path) -> int:
    with change_workspace(root) as ws:
        record = add_evidence(ws, ws.finding(args.finding_id), Path(args.input), args.reason)
    _emit(args, record, [f"{record['id']} recorded for {record['finding_id']} (a cleaned copy)."])
    return 0


def cmd_note(args: argparse.Namespace, root: Path) -> int:
    with change_workspace(root) as ws:
        record = add_note(ws, ws.finding(args.finding_id), args.field, args.text)
    _emit(args, record, [f"{record['field']} saved for {record['finding_id']}."])
    return 0


def cmd_verify(args: argparse.Namespace, root: Path) -> int:
    with change_workspace(root) as ws:
        record = add_verification(
            ws,
            ws.finding(args.finding_id),
            check_id=args.check_id,
            outcome=args.outcome,
            revision=args.revision,
            evidence_ids=args.evidence_id,
            reason=args.reason,
        )
    _emit(args, record, [f"{record['id']} recorded: {record['outcome']}. {record['source']}."])
    return 0


def cmd_status(args: argparse.Namespace, root: Path) -> int:
    with change_workspace(root) as ws:
        finding = ws.finding(args.finding_id)
        entry = change_status(
            ws,
            finding,
            args.status,
            reason=args.reason,
            evidence_ids=args.evidence_id,
            fix_ref=args.fix_ref,
            fix_revision=args.fix_revision,
            verification_id=args.verification_id,
        )
    _emit(args, entry, [f"{finding['id']}: {entry['from']} -> {entry['to']}"])
    return 0


def cmd_report(args: argparse.Namespace, root: Path) -> int:
    ws = open_workspace(root)
    report = build_report(ws, ws.scope(args.scope))
    _out(render_json(report) if args.format == "json" else render_markdown(report))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghost-hunter",
        description="Keep an honest record of a security review of a repository you own or may assess. "
        "Runs no repository code and uses no network.",
        epilog="Exit codes: 0 done, 2 invalid input, 3 refused by a rule, 4 file or workspace problem.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"ghost-hunter {__version__}")
    parser.add_argument(
        "--workspace",
        metavar="PATH",
        help="workspace folder (default: $GHOST_HUNTER_WORKSPACE, then ./.ghost-hunter)",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(group: Any, name: str, handler: Any, text: str, json_flag: bool = True) -> argparse.ArgumentParser:
        sub = group.add_parser(name, help=text, description=text, allow_abbrev=False)
        sub.set_defaults(handler=handler, json=False)
        if json_flag:
            sub.add_argument("--json", action="store_true", help="print one JSON document")
        return sub

    add(commands, "init", cmd_init, "Create the workspace. Safe to repeat: it never resets one.")
    add(commands, "doctor", cmd_doctor, "Check the workspace. Scans nothing and installs nothing.")
    sub = add(commands, "inventory", cmd_inventory, "List what is in a repository, without running it.")
    sub.add_argument("--repo", required=True, metavar="PATH")
    sub = add(commands, "import", cmd_import, "Add findings from a scanner's JSON report.")
    sub.add_argument("--format", required=True, choices=["semgrep"])
    sub.add_argument("--input", required=True, metavar="FILE")
    sub.add_argument("--revision", metavar="COMMIT", help="the commit that was scanned, if you know it")
    sub.add_argument("--scope", metavar="SCOPE_ID", help="needed when the workspace has several scopes")
    sub = add(commands, "report", cmd_report, "Print a report of one scope.", json_flag=False)
    sub.add_argument("--format", required=True, choices=["markdown", "json"])
    sub.add_argument("--scope", metavar="SCOPE_ID")

    findings = commands.add_parser("findings", help="List, show and update findings", allow_abbrev=False)
    actions = findings.add_subparsers(dest="action", required=True, metavar="ACTION")
    sub = add(actions, "list", cmd_list, "List findings.")
    sub.add_argument("--status", choices=STATUSES)
    sub.add_argument("--severity", choices=SEVERITIES)
    sub.add_argument("--scope", metavar="SCOPE_ID")
    sub = add(actions, "add", cmd_add, "Add something you found by reading the code. It starts as suspected.")
    sub.add_argument("--guide", required=True, metavar="NAME", help="the review guide or topic")
    sub.add_argument("--title", required=True, metavar="TEXT")
    sub.add_argument("--path", required=True, metavar="FILE", help="path inside the repository")
    sub.add_argument("--line", required=True, type=int, metavar="NUMBER")
    sub.add_argument("--severity", default="unknown", choices=SEVERITIES)
    sub.add_argument("--reason", required=True, metavar="TEXT", help="what you saw and why it matters")
    sub.add_argument("--revision", metavar="COMMIT")
    sub.add_argument("--scope", metavar="SCOPE_ID")
    sub = add(actions, "show", cmd_show, "Print one finding as JSON.", json_flag=False)
    sub.add_argument("finding_id", metavar="FINDING_ID")
    sub = add(actions, "evidence", cmd_evidence, "Store a cleaned copy of a text file as evidence.")
    sub.add_argument("finding_id", metavar="FINDING_ID")
    sub.add_argument("--input", required=True, metavar="FILE")
    sub.add_argument("--reason", required=True, metavar="TEXT", help="what this evidence shows")
    sub = add(actions, "note", cmd_note, "Write your own assessment into a finding. Older notes are kept.")
    sub.add_argument("finding_id", metavar="FINDING_ID")
    sub.add_argument("--field", required=True, choices=NOTE_FIELDS)
    sub.add_argument("--text", required=True, metavar="TEXT")
    sub = add(actions, "verify", cmd_verify, "Record the outcome of a check you ran yourself. Runs nothing.")
    sub.add_argument("finding_id", metavar="FINDING_ID")
    sub.add_argument("--check-id", required=True, metavar="ID")
    sub.add_argument("--outcome", required=True, choices=VERIFY_OUTCOMES)
    sub.add_argument("--revision", required=True, metavar="COMMIT")
    sub.add_argument("--evidence-id", action="append", metavar="ID", help="needed for passed and failed")
    sub.add_argument("--reason", required=True, metavar="TEXT", help="why this check is relevant")
    sub = add(actions, "status", cmd_status, "Change the status of a finding.")
    sub.add_argument("finding_id", metavar="FINDING_ID")
    sub.add_argument("--status", required=True, choices=STATUSES)
    sub.add_argument("--reason", required=True, metavar="TEXT")
    sub.add_argument("--evidence-id", action="append", metavar="ID", help="needed for reproduced and confirmed")
    sub.add_argument("--fix-ref", metavar="REFERENCE", help="needed for fixed")
    sub.add_argument("--fix-revision", metavar="COMMIT", help="for fixed, unless --fix-ref is a commit id")
    sub.add_argument("--verification-id", metavar="ID", help="needed for retested")
    return parser


def main(argv: list[str] | None = None) -> int:
    # File names can hold characters the terminal's encoding lacks.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    # Not resolved: a symlinked workspace has to be seen and refused.
    root = Path(os.path.abspath(select_workspace(args.workspace)))
    try:
        return args.handler(args, root)
    except GhostHunterError as exc:
        sys.stderr.write(f"ghost-hunter: {exc.kind}: {clean_line(exc.message, 500)}\n")
        return exc.exit_code
    except BrokenPipeError:
        # The reader (head, less) went away. Keep Python from complaining at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except OSError:
        sys.stderr.write("ghost-hunter: operational failure: a file could not be read or written\n")
        return OperationalError.exit_code
