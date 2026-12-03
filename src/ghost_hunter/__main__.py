"""Allow ``python -m ghost_hunter`` as an alternative to the console script."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":  # pragma: no cover - exercised via subprocess tests
    sys.exit(main())
