# Ghost Hunter

Ghost Hunter helps you do a security review of a code repository and keep an honest record of it. You bring the
scanner results and your own checks. It stores them, removes secrets, and makes a report that says what was checked
**and what was not**.

Use it only on repositories you own or have permission to assess.

- It never runs code from the repository, and it never uses the network.
- It needs Python 3.11 or newer and nothing else. No API key.
- It does not find bugs by itself. Findings come from a [Semgrep](https://semgrep.dev) JSON report, or you add them by
  hand. Twelve [review guides](skills/README.md) help you or an AI agent look.

## Install

```sh
git clone https://github.com/GhostChatDev/ghost-hunter
cd ghost-hunter
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/ghost-hunter --help
```

`python -m ghost_hunter` works too.

## A full review

```sh
ghost-hunter init
ghost-hunter inventory --repo ../my-app

# Run Semgrep yourself, then import its report:
#   cd ../my-app && semgrep scan --config auto --json > ../semgrep.json
ghost-hunter import --format semgrep --input ../semgrep.json --revision 1a2b3c4
ghost-hunter findings list

# Found something by reading the code? Add it:
ghost-hunter findings add --guide authorization-tenant-isolation --title "Order page has no owner check" --path src/orders.py --line 40 --severity high --reason "The id from the URL is used without a user filter"
```

Every finding starts as `suspected`. To move it on, you have to show why:

```sh
# Save what you saw (a text file). Secrets are removed from the saved copy.
ghost-hunter findings evidence GH-123 --input request.txt --reason "Returns another user's order"
ghost-hunter findings status GH-123 --status confirmed --evidence-id EV-0001 --reason "Seen on a local copy"
ghost-hunter findings note GH-123 --field remediation --text "Filter by the signed-in user's id"

# After you fixed it:
ghost-hunter findings status GH-123 --status fixed --fix-ref 9f8e7d6 --reason "Query now filters by user"
ghost-hunter findings evidence GH-123 --input retest.txt --reason "The same request now returns 404"
ghost-hunter findings verify GH-123 --check-id order-access-test --outcome passed --revision 9f8e7d6 --evidence-id EV-0002 --reason "Same request, fixed version"
ghost-hunter findings status GH-123 --status retested --verification-id VR-0001 --reason "The fix works"

ghost-hunter report --format markdown > report.md
```

## Status rules

| From | To |
|---|---|
| suspected | reproduced, confirmed, rejected |
| reproduced | confirmed, rejected |
| confirmed | fixed, rejected |
| fixed | retested, confirmed |
| retested | confirmed |
| rejected | suspected |

- Every change needs a reason.
- `reproduced` and `confirmed` need evidence that belongs to that finding.
- `fixed` needs a fix reference and the commit that has the fix (`--fix-revision`, or a commit id as `--fix-ref`).
- `retested` needs a **passed** check, recorded **after** the latest fix, for the **same commit** as the fix.
- History, evidence, notes, fixes and checks are only added to, never removed.

## Good to know

- **Output:** results go to stdout and errors to stderr. Add `--json` for one JSON document. `findings show` and
  `report --format json` always print JSON.
- **Exit codes:** `0` done (also when there are findings), `2` wrong input, `3` refused by a safety or status rule, `4` a
  file or workspace problem.
- **Workspace:** `--workspace PATH`, else `$GHOST_HUNTER_WORKSPACE`, else `./.ghost-hunter`. It ignores itself in Git.
  See [docs/workspace.md](docs/workspace.md).
- **Secrets:** removal is best effort. Read a report before you share it. See [docs/redaction.md](docs/redaction.md).
- **Imports and inventory:** what is read, skipped and kept is in [docs/data.md](docs/data.md).

## Limits

- No findings does not mean the code is safe. The report says "No findings from the completed checks." and lists gaps.
- A check result is what *you* recorded. Ghost Hunter did not run it.
- The history is a normal file. Someone who can edit the workspace can edit the history.
- Tested on Linux with Python 3.11 and 3.13. macOS should work. Windows is not tested.

## For developers

```sh
.venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest
```

The plan this was built from is [docs/build-specification.md](docs/build-specification.md). It stops in the middle of
section 15, so eight of the twelve guide topics were chosen while building ([list](skills/README.md)).

MIT licence. Nothing was copied from other projects: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[docs/upstream-review.md](docs/upstream-review.md).
