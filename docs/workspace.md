# Workspace

```
.ghost-hunter/
  .gitignore     "*", so Git leaves the folder alone
  config.json    settings
  state.json     scopes, checks, imports, findings and their history
  evidence/      cleaned evidence text: EV-0001.txt, EV-0002.txt, ...
  .lock          used while a command changes something
```

**Which one is used:** `--workspace PATH` (before the command), else `$GHOST_HUNTER_WORKSPACE`, else `./.ghost-hunter`.
Parent folders are never searched. Only `init` creates a workspace.

**`init` twice is safe.** It says the workspace exists and changes nothing. It refuses a folder that has other files in
it, a symlink, and a damaged workspace. It never repairs or resets one.

**`doctor`** checks the settings, the state and every evidence file (is it there, and is it unchanged?). It exits with
`4` when something is wrong. Semgrep not being installed is only information.

## Settings (`config.json`)

| Key | Default | Meaning |
|---|---|---|
| `schema_version` | 1 | must be 1 |
| `workspace_name` | `ghost-hunter` | a label |
| `actor` | `reviewer` | the name written into the history. It is not checked. |
| `max_files` | 50000 | most files counted in an inventory |
| `max_file_bytes` | 1 MB | a larger file is skipped and counted |
| `max_total_bytes` | 2 GB | total size of the counted files. Only 1 KB of each is read. |
| `max_depth` | 24 | folders inside folders |
| `max_import_bytes`, `max_results` | 8 MB, 5000 | limits for one scanner report |
| `max_evidence_bytes` | 256 KB | limit for one evidence file |
| `ignore_patterns` | `[]` | extra ignore rules, in `.gitignore` style |
| `default_severity` | `unknown` | used when the scanner's severity is not known |

An unknown key, a wrong type or a value out of range stops every command before it changes anything. The file is read
only from the workspace. Settings inside the inspected repository are never used.

## Safety

- Every change is made under a lock and written to a new file that then replaces the old one. A command that fails, or
  is stopped, leaves the old state. Two commands at once run one after the other; after 10 seconds of waiting the
  second one gives up with exit code 4.
- The lock works on one computer. Don't share a workspace over a network drive.
- Workspace files and folders must not be symlinks. Input files must be normal files, not symlinks or pipes.
- Not covered: another program that swaps workspace *folders* while a command is running.
- `state.json` is a normal file. The history is append-only for this tool, but it is not tamper-proof.
