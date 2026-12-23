"""The documents and guides must match the program."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from ghost_hunter.cli import build_parser
from ghost_hunter.config import Config

ROOT = Path(__file__).parent.parent
SKILLS = [
    "ai-agent-tool-safety", "api-input-validation", "authentication-sessions", "authorization-tenant-isolation",
    "business-logic-abuse-limits", "ci-cd-workflows", "cryptography-data-protection", "dependency-supply-chain",
    "file-upload-path-handling", "injection-output-encoding", "secrets-configuration", "ssrf-outbound-requests",
]  # fmt: skip
SECTIONS = [
    "Where to look", "Questions", "What proves it", "Often not a problem", "How to fix it", "Retest", "Write it down",
]  # fmt: skip
DOCS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *sorted((ROOT / "skills").rglob("*.md"))]
DOCS = [path for path in DOCS if path.name != "build-specification.md"]


def test_exactly_these_twelve_guides() -> None:
    assert sorted(path.parent.name for path in (ROOT / "skills").glob("*/SKILL.md")) == SKILLS


@pytest.mark.parametrize("name", SKILLS)
def test_guide_header_and_sections(name: str) -> None:
    text = (ROOT / "skills" / name / "SKILL.md").read_text("utf-8")
    header = re.match(r"---\nname: (.+)\ndescription: (.+)\n---\n\n# ", text)
    assert header and header[1] == name
    assert 60 < len(header[2]) <= 1024
    # Plain YAML text: a colon with a space, or " #", would break the header.
    assert not re.search(r""": | #|^["'\[{&*!|>%@`-]""", header[2])
    assert re.findall(r"^## (.+)$", text, re.M) == SECTIONS
    assert f"({name}/SKILL.md)" in (ROOT / "skills" / "README.md").read_text("utf-8")


@pytest.mark.parametrize("path", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_commands_and_links_in_documents_work(path: Path) -> None:
    text = path.read_text("utf-8")
    for block in re.findall(r"```sh\n(.*?)```", text, re.S):
        for line in block.replace("\\\n", " ").splitlines():
            words = shlex.split(line, comments=True)
            if words[:1] == ["ghost-hunter"]:
                words = words[: words.index(">")] if ">" in words else words
                build_parser().parse_args(words[1:])  # exits when the command is wrong
    for link in re.findall(r"\]\((?!https?://|#)([^)#\s]+)", text):
        assert (path.parent / link).exists(), link


def test_every_setting_is_documented() -> None:
    text = (ROOT / "docs" / "workspace.md").read_text("utf-8")
    assert [key for key in Config().to_dict() if f"`{key}`" not in text] == []
