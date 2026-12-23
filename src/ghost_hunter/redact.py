"""Best-effort secret redaction and untrusted-text sanitising.

Order matters and is always the same: control characters go first (so a secret
cannot be hidden by splitting it), then secrets, and Markdown escaping last (an
escaped ``ghp\\_...`` would no longer look like a token).

It would rather hide a harmless value than leak a key, but it is *best effort*:
a password in ordinary prose is not recognised. Review exports before sharing.
"""

from __future__ import annotations

import re
from typing import Final

from . import SECURE_CLAIM

REDACTED: Final = "[REDACTED]"

_VALUE = r"(?:\[REDACTED\]|\"[^\"\n]{1,512}\"?|'[^'\n]{1,512}'?|[^\s'\",;]{3,})"
_NAMES = (
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|encryption[_-]?key|"
    r"signing[_-]?key|secret|passwd|password|passphrase|pwd|token|credentials?)"
)

#: (name, pattern, replacement). Documented in docs/redaction.md.
PATTERNS: Final[tuple[tuple[str, re.Pattern[str], str], ...]] = (
    # An unterminated block is removed to the end of the text.
    (
        "private key block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
            r"(?:.*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|.*)",
            re.S,
        ),
        REDACTED,
    ),
    (
        "URL credentials",
        re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,20}://)[^\s/@]{1,256}@"),
        r"\1" + REDACTED + "@",
    ),
    (
        "authorization header",
        re.compile(
            r"(?i)\b((?:proxy-)?authorization['\"]?\s{0,4}[:=])\s{0,4}['\"]?"
            r"(?:(?:basic|bearer|digest|token|negotiate|ntlm|apikey|aws4-hmac-sha256)\b[^\n]{0,4096}"
            r"|[^\s'\"]{12,})"
        ),
        r"\1 " + REDACTED,
    ),
    (
        "cookie header",
        re.compile(r"(?i)\b((?:set-)?cookie['\"]?\s{0,4}:)[^\n=]{1,256}=[^\n]{0,4096}"),
        r"\1 " + REDACTED,
    ),
    ("bearer token", re.compile(r"(?i)\b(bearer)\s{1,4}[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + REDACTED),
    ("sk- style key", re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_-]{16,}"), REDACTED),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"), REDACTED),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}"), REDACTED),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}"), REDACTED),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{20,}"), REDACTED),
    ("AWS access key id", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"), REDACTED),
    ("Slack token", re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"), REDACTED),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), REDACTED),
    ("Stripe key", re.compile(r"\b[srp]k_(?:live|test)_[A-Za-z0-9]{10,}"), REDACTED),
    (
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]{0,})?"),
        REDACTED,
    ),
    # Matches DB_PASSWORD=..., "client_secret": "...", secretKey: ...
    (
        "secret assignment",
        re.compile(r"(?i)(" + _NAMES + r"[\w-]{0,32}['\"]?\s{0,8}(?::=|=>|={1,3}|:)\s{0,8})" + _VALUE),
        r"\1" + REDACTED,
    ),
    (
        "email address",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}\b"),
        REDACTED,
    ),
)

_TERMINAL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]?")
_INVISIBLE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_CLAIM = re.compile(re.escape(SECURE_CLAIM.rstrip(".")).replace(r"\ ", r"\s+"), re.I)
_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+\-.!|>~:@])")


def sanitize(text: str) -> str:
    """Remove terminal escapes, control, invisible and bidirectional characters."""
    out = text.replace("\r\n", "\n").replace("\r", "\n")
    out = _INVISIBLE.sub("", _TERMINAL.sub("", out))
    return _SURROGATE.sub("\ufffd", out)


def redact(text: str) -> str:
    """Replace recognised credentials and email addresses."""
    for _name, pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def clean(text: str) -> str:
    """The pipeline used before anything untrusted is stored or printed."""
    return redact(sanitize(text))


def clean_line(text: str, limit: int = 600) -> str:
    """``clean`` for a single-line value: whitespace collapsed, length bounded."""
    out = " ".join(clean(text).split())
    return out if len(out) <= limit else out[:limit] + "...[truncated]"


def drop_claim(text: str) -> str:
    """A report must never say the repository is secure, not even in a quote."""
    return _CLAIM.sub("[claim removed]", text)


def markdown(text: object, limit: int = 600) -> str:
    """Untrusted text as inert Markdown: no links, images, HTML or headings."""
    if text is None:
        return ""
    out = drop_claim(clean_line(str(text), limit))
    out = out.replace("&", "&amp;").replace("<", "&lt;")
    return _MARKDOWN.sub(r"\\\1", out)
