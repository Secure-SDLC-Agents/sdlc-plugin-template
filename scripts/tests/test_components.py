"""Checks that each subagent's instructions match the tools it has. Run: python3 -m unittest discover -s scripts/tests

The Markdown files are prompts, so nothing else notices when an agent is told to use a skill it cannot
load, or to write a file without a tool for it.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[2]
AGENTS = sorted((ROOT / "agents").glob("*.md"))
SKILLS = {path.parent.name for path in (ROOT / "skills").glob("*/SKILL.md")}
FRONTMATTER_RE = re.compile(r"\A---\n(.*?)\n---\n", re.S)
NAMED_SKILL_RE = re.compile(r"`([a-z][a-z0-9-]*)` skill\b")


def split(path: Path) -> Tuple[Dict[str, List[str]], str]:
    """The frontmatter as lists ("a, b" and "- a" lines alike) and the body."""
    text = path.read_text(encoding="utf-8")
    match = FRONTMATTER_RE.match(text)
    if not match:
        raise AssertionError(f"{path.name} has no frontmatter")
    fields: Dict[str, List[str]] = {}
    key = ""
    for line in match.group(1).splitlines():
        if line.lstrip().startswith("- "):
            fields[key].append(line.split("- ", 1)[1].strip())
        else:
            key, _, value = line.partition(":")
            fields[key] = [item.strip() for item in value.split(",") if item.strip()]
    return fields, text[match.end():]


class AgentTests(unittest.TestCase):
    def test_there_is_an_agent_to_check(self) -> None:
        self.assertTrue(AGENTS)

    def test_agents_can_load_the_skills_they_are_told_to_use(self) -> None:
        for path in AGENTS:
            with self.subTest(path.name):
                fields, body = split(path)
                preloaded = set(fields.get("skills", []))
                self.assertLessEqual(preloaded, SKILLS, "`skills` names a skill this plugin does not have")
                if "Skill" not in fields["tools"]:
                    self.assertLessEqual(set(NAMED_SKILL_RE.findall(body)), preloaded)

    def test_read_only_agents_are_not_told_to_write(self) -> None:
        for path in AGENTS:
            with self.subTest(path.name):
                fields, body = split(path)
                if {"Write", "Edit"} & set(fields["tools"]):
                    continue
                self.assertIn("You write no files", body)
                self.assertNotRegex(body, r"(?i)\b(write|save) (the|your) findings to\b")


if __name__ == "__main__":
    unittest.main()
