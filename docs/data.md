# What is read and kept

## Inventory

`ghost-hunter inventory --repo PATH` lists a folder. It opens a file only to read its first 1024 bytes (is it binary?)
or when it is a `.gitignore`. It keeps names, counts and reasons, never contents. It looks for no vulnerabilities.

Skipped and counted, with the reason: `git_metadata`, `ghost_hunter_workspace`, `dependency_or_build_folder` (such as
`node_modules`, `vendor`, `.venv`, `dist`, `build`, `target`), `ignored_by_gitignore`, `ignored_by_config`, `symlink`,
`special_file`, `binary_file`, `oversized_file`, `byte_budget_limit`, `depth_limit`, `unreadable`, `unsafe_name`. The
result lists the first 200 skipped paths and counts the rest.

**Ignore rules.** Read: `.gitignore` in every folder, negation with `!`, `/` anchors, folder-only rules, `*`, `?`, `**`,
`[a-z]`, backslash escapes. The tests compare the answers with real Git. Not read: your global ignore file,
`.git/info/exclude`, classes like `[[:alpha:]]`, a backslash inside `[...]`, and patterns that are very long or have more
than three `**`. Rules that can't be used are counted in `unusable_ignore_patterns`. Git keeps showing a *tracked* file
that matches a rule; Ghost Hunter skips it.

**Revision.** Read from `.git/HEAD`, the branch file or `packed-refs`, without starting Git. For a worktree, a submodule
or a folder below the repository root it says `unavailable`.

## Semgrep import

The whole report is checked first. One wrong result refuses the file, and nothing is added. Messages name the number of
the result and never quote it.

| Semgrep severity | Ghost Hunter |
|---|---|
| `CRITICAL` | critical |
| `ERROR`, `HIGH` | high |
| `WARNING`, `MEDIUM` | medium |
| `INFO`, `LOW` | low |
| `INVENTORY` | info |
| anything else, or none | `default_severity` (unknown) |

Confidence is `metadata.confidence` (`HIGH`, `MEDIUM`, `LOW`), else unknown. It is never guessed from the severity. The
original labels are kept too.

Not kept: matched source lines, the full report, and the text of scan errors (only their number). A report that lists
errors makes the check `semgrep-scan` **failed**, and one without an `errors` list makes it **unavailable**. Both are
shown as gaps.

**Same finding again?** A finding is recognised by the repository folder, the tool, the rule id, the file path and the
exact lines and columns (`ghost-hunter-fingerprint-v1`). Importing again adds no copy and never changes its status,
notes or evidence. When code moves to another line it becomes a **new** finding. The same repository in another folder
is another scope.

Several scopes in one workspace? Name one with `--scope`. `ghost-hunter doctor` lists them.

## Findings added by hand

`findings add` records the tool as `manual-review` and starts as suspected. The guide name, title, path and line decide if
it is the same finding again; adding it twice is refused. Ghost Hunter does not check that the file or line exists.

## Reports

Both formats come from the same saved data. They show the scope, the checks (completed, failed, skipped, unavailable),
the findings by status and severity, evidence ids with their reason, checks you recorded, fixes, history and gaps. They
do not include the evidence text itself: that stays in the workspace.
