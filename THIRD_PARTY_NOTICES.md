# Third-party notices

Ghost Hunter contains no third-party code, text, skills or assets, and it has no runtime dependencies.

Only for development: [pytest](https://github.com/pytest-dev/pytest) and [Ruff](https://github.com/astral-sh/ruff),
both MIT. They are installed from PyPI and are not part of this repository.

Semgrep is a separate program. Ghost Hunter reads its JSON report format and does not include or start it. The test
report in `tests/fixtures/` was written by hand.

The idea of a guided review with skill files was compared with
[elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter). Nothing was copied from it, and
its authors are not connected with this project. Details: [docs/upstream-review.md](docs/upstream-review.md).
