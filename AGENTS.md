# AGENTS.md

## Rules
- Defensive use only: repositories the reviewer owns or may assess. Never add a live-target scanner, an exploit, a
  payload list or a "run this for me" option.
- The product runs no repository code, starts no process and opens no network connection. Python standard library only.
  `tests/test_workspace.py` checks this.
- Scanner reports, evidence and file names are untrusted. Clean them with `redact.clean` before saving, and escape them
  with `redact.markdown` in Markdown. Error messages never quote them.
- `docs/build-specification.md` is the owner's spec. It is cut off in section 15; do not invent the missing text there.
- Status rules live in `lifecycle.py`. Never loosen a rule or a test to make something pass.
- Test data uses fake credentials only.
- After a change run `ruff check .` and `python -m pytest`, and report what they printed.

## File map
- `src/ghost_hunter/cli.py`: commands, output, exit codes
- `store.py`: workspace files, the lock, atomic writes; `config.py`: `config.json`
- `inventory.py`, `ignore.py`, `gitmeta.py`: list a repository, `.gitignore` rules, the Git revision without Git
- `finding.py`: the shape of a finding, and adding one by hand; `semgrep.py`: the import; `fingerprint.py`: how a finding is recognised again
- `lifecycle.py`: evidence, notes, verifications, status changes; `reports.py`: Markdown and JSON
- `paths.py`: safe reads and path rules; `redact.py`: secret removal and escaping
- `skills/<name>/SKILL.md`: twelve review guides; `docs/`: details; `tests/`: pytest
- `completebuildplan.md`: what comes next, 12 steps, one pull request per step
