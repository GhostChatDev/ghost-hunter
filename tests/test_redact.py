from __future__ import annotations

import re
import time

import pytest

from ghost_hunter.redact import REDACTED, clean, clean_line, markdown

FAKE = "FAKE" + "0123456789abcdefABCDEF" * 2


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"DB_PASSWORD={FAKE}", FAKE),
        ('{"client_secret": "two words here"}', "words"),
        ("secretKey: 'abc123'", "abc123"),
        ('if password == "hunter22":', "hunter22"),
        ("passphrase => correct-horse", "correct-horse"),
        (f"Authorization: Bearer {FAKE}", FAKE),
        ('Authorization: Digest username="bob", response="abc"', "bob"),
        (f"curl -H 'Authorization: {FAKE}'", FAKE),
        ("Set-Cookie: sid=abc123; Path=/", "abc123"),
        ("cookie: a=1; session=zzz", "zzz"),
        (f"ghp_{FAKE}", FAKE),
        (f"x_ghp_{FAKE}", FAKE),
        (f"github_pat_{FAKE}", FAKE),
        (f"glpat-{FAKE}", FAKE),
        (f"sk-ant-{FAKE}", FAKE),
        ("AKIAABCDEFGHIJKLMNOP", "AKIA"),
        (f"xoxb-{FAKE}", FAKE),
        (f"sk_live_{FAKE}", FAKE),
        (f"eyJ{FAKE}.{FAKE}.{FAKE}", FAKE),
        ("postgres://bob:s3cret@db/x", "s3cret"),
        ("mail bob@example.com now", "bob@"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MII"),
        ("-----BEGIN PRIVATE KEY-----\nMIIabc never closed", "MII"),
    ],
)
def test_common_credentials_are_removed(text: str, secret: str) -> None:
    out = clean(text)
    assert secret not in out
    assert REDACTED in out
    assert clean(out) == out  # stable when cleaned again
    assert secret not in markdown(text)


def test_a_secret_split_by_invisible_characters_is_still_found() -> None:
    assert FAKE[-10:] not in clean(f"ghp_{FAKE[:8]}\u200b\x00{FAKE[8:]}")


def test_escaping_happens_after_redaction() -> None:
    assert "0123456789" not in markdown(f"token ghp_{FAKE}")


def test_ordinary_text_is_left_alone() -> None:
    text = "Missing authorization: the handler reads any row. Set the cookie flag. See line 12."
    assert clean(text) == text


def test_terminal_and_bidi_sequences_are_removed() -> None:
    assert clean("a\x1b[31mred\x1b[0m\x1b]0;title\x07b\u202ec\x9b1m") == "aredbc1m"


def test_markdown_cannot_make_links_images_html_or_rows() -> None:
    out = markdown("# hi\n![x](http://e.invalid/a.png) <img src=x> [a](b) | `c` &lt;b> https://e.invalid")
    assert "\n" not in out
    assert "&amp;lt;b" in out
    active = re.sub(r"\\.", "", out)  # what is left after the escaped characters
    assert not set("#![]()<>|`:.") & set(active)
    assert markdown("This  repository is SECURE") == "\\[claim removed\\]"


def test_long_lines_are_cut_with_a_mark() -> None:
    assert clean_line("x" * 50, 10) == "x" * 10 + "...[truncated]"


@pytest.mark.parametrize(
    "text", ["a" * 256_000, "secret" * 40_000, "-----BEGIN " * 20_000, "eyJ" * 80_000, "a@" * 100_000,
             "token " * 40_000, "x://" * 60_000, "cookie:" * 30_000, "\x1b]" * 100_000, "=" * 200_000],
)  # fmt: skip
def test_hostile_text_does_not_take_long(text: str) -> None:
    begin = time.monotonic()
    clean(text)
    assert time.monotonic() - begin < 3
