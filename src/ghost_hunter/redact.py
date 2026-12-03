"""Best-effort secret redaction and untrusted-text sanitising.

Redaction runs **before persistence and before output** on every string that
came from a scanner, a repository file name, a user-supplied reason or an
evidence file. It is deliberately conservative (it would rather over-redact a
harmless number than leak a key) but it is *best effort*: it cannot promise to
remove every secret or personal datum. Exports should still be reviewed by a
human before they are shared.

Only obviously fake credentials are used in the tests and fixtures.
"""

from __future__ import annotations

import re
from typing import Final

REDACTED: Final = "[REDACTED]"

_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.S,
        ),
    ),
    ("openai_style_key", re.compile(r"\b(?:sk|rk)-[A-Za-z0-9_\-]{16,}")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret_access_key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*\S+")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("authorization_header", re.compile(r"(?i)\b(?:proxy-)?authorization\s*[:=]\s*(?:bearer|basic|token)?\s*[^\s'\"]{6,}")),
    ("cookie_header", re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^\n'\"]{6,}")),
    (
        "secret_assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|password|passwd|pwd|token|access[_-]?key|"
            r"client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?"
        ),
    ),
    ("url_userinfo", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]{1,64}:[^\s/@]{1,64}@")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,64}\.[A-Za-z]{2,12}\b")),
)

#: URL user information keeps the scheme but loses the credentials.
_URL_USERINFO_SUB = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]{1,64}:[^\s/@]{1,64}@")
#: Terminal escapes are removed so output cannot rewrite the reviewer's terminal.
_TERMINAL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
#: HTML/XML tags and auto-linking are neutralised in imported text.
_HTML_TAG = re.compile(r"<\s*/?\s*(?:script|iframe|img|a|svg|object|embed|link|style)\b[^>]*>", re.I)
_HTML_ANY = re.compile(r"</?[A-Za-z][^>]{0,200}>")


def redact(text: str) -> str:
    """Return ``text`` with best-effort credential and PII redaction applied."""
    if not text:
        return text
    out = _TERMINAL.sub("", text)
    out = _URL_USERINFO_SUB.sub(lambda m: m.group(1) + REDACTED + "@", out)
    for _name, pattern in _PATTERNS:
        out = pattern.sub(REDACTED, out)
    return out


def sanitize_untrusted(text: str, *, escape_markdown: bool = False) -> str:
    """Neutralise control sequences, HTML tags; optionally escape Markdown."""
    out = _TERMINAL.sub("", text)
    out = _CONTROL.sub("", out)
    out = _HTML_TAG.sub("[removed-html]", out)
    out = _HTML_ANY.sub("[removed-html]", out)
    if escape_markdown:
        out = re.sub(r"([\\`*_{}\[\]()#+\-.!|>~])", r"\\\1", out)
    return out


def redact_untrusted(text: str, *, escape_markdown: bool = False) -> str:
    """The pipeline used on every imported or user-supplied string."""
    return redact(sanitize_untrusted(text, escape_markdown=escape_markdown))


def looks_secret_free(text: str) -> bool:
    """True when no pattern matched; used only for tests and doctor hints."""
    return redact(text) == text
