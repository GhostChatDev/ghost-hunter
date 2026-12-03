"""Error types and the exit-code contract of the Ghost Hunter CLI.

Exit codes
----------
0  success (finding presence alone is never a failure)
2  invalid input, malformed configuration, unsupported schema version
3  policy violation (unsafe path, invalid status transition, missing evidence)
4  operational failure (unreadable or unwritable workspace, lock contention)
"""

from __future__ import annotations


class GhostHunterError(Exception):
    """Base class for every expected Ghost Hunter failure."""

    exit_code = 2
    kind = "error"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class UsageError(GhostHunterError):
    """Invalid user input: bad flags, malformed import file, bad values."""

    exit_code = 2
    kind = "invalid input"


class ConfigError(UsageError):
    """Malformed, unsupported or unsafe workspace configuration."""

    kind = "configuration error"


class PolicyError(GhostHunterError):
    """A safety or lifecycle rule refused the operation."""

    exit_code = 3
    kind = "policy violation"


class TransitionError(PolicyError):
    """A finding status change is not allowed by the documented matrix."""

    kind = "invalid status transition"


class OperationalError(GhostHunterError):
    """Filesystem or workspace failure outside the user's direct control."""

    exit_code = 4
    kind = "operational failure"
