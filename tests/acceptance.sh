#!/usr/bin/env bash
# Install into a new environment and run a whole review with the real command, each step its own process.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -r "$here" "$work/source" # a build must not leave files in the checkout
"${PYTHON:-python3}" -m venv "$work/venv"
"$work/venv/bin/pip" install --quiet "$work/source"
cd "$work"
gh() { "$work/venv/bin/ghost-hunter" "$@"; }
id_of() { python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])'; }

mkdir -p app/src
echo "print('hello')" > app/src/orders.py
gh init
gh inventory --repo app
gh import --format semgrep --input "$here/tests/fixtures/semgrep-synthetic.json" --revision aaaaaaa
finding="$(gh findings list --severity high --json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
echo "The query contained the input." > seen.txt
evidence="$(gh findings evidence "$finding" --input seen.txt --reason "Shows the query" --json | id_of)"

# A rule must refuse this, with exit code 3 and nothing on stdout.
code=0
out="$(gh findings status "$finding" --status retested --reason "Skip the steps" 2> refused.txt)" || code=$?
[ "$code" = 3 ] && [ -z "$out" ] && [ -s refused.txt ]

gh findings status "$finding" --status confirmed --evidence-id "$evidence" --reason "Seen locally"
gh findings status "$finding" --status fixed --fix-ref bbbbbbb --reason "Uses parameters"
check="$(gh findings verify "$finding" --check-id sql-test --outcome passed --revision bbbbbbb \
  --evidence-id "$evidence" --reason "Same input" --json | id_of)"
gh findings status "$finding" --status retested --verification-id "$check" --reason "Passes now"
gh import --format semgrep --input "$here/tests/fixtures/semgrep-synthetic.json" --revision aaaaaaa
gh doctor
gh report --format markdown > report.md
grep -q "$finding" report.md
gh report --format json | python3 -c '
import json, sys
counts = json.load(sys.stdin)["counts"]
assert counts["total"] == 2 and counts["by_status"]["retested"] == 1, counts'
"$work/venv/bin/python" -m ghost_hunter --version
echo "Acceptance run passed."
