"""Reader-facing coverage checks, independently runnable without product imports."""
from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "History", "Capture", "Reload", "Timestamps", "Exclusions", "Concurrency",
    "Drafts", "Discovery", "Stashes", "Records", "Privacy", "Filesystems",
}


def section(text, heading):
    parts = text.split("\n## " + heading + "\n")
    if len(parts) != 2:
        raise ValueError("Missing or duplicate heading: " + heading)
    return parts[1].split("\n## ", 1)[0]


def table(text, columns):
    rows = {}
    for line in text.splitlines():
        if not line.startswith("|") or re.fullmatch(r"[| :\-]+", line):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if cells[0] in {"ID", "Risk"}:
            continue
        if len(cells) != columns or not all(cells) or cells[0] in rows:
            raise ValueError("Malformed or duplicate row: " + line)
        rows[cells[0]] = cells[1:]
    return rows


def validate(readme, evidence, limits):
    register = table(section(evidence, "Deferred register"), 3)
    pending = table(section(evidence, "What remains outside the demonstrated behavior"), 2)
    summary = table(section(readme, "Known limits"), 2)
    if set(register) != EXPECTED or set(pending) != EXPECTED:
        raise ValueError("Risk missing from the register or scenarios")
    if len(summary) != len(EXPECTED) or set(summary) != {row[1] for row in register.values()}:
        raise ValueError("README risks do not match the register")
    for key, (link, label) in register.items():
        target = re.fullmatch(r"\[[^]]+\]\(docs/limitations\.md#([a-z0-9-]+)\)", link)
        if not target:
            raise ValueError("Bad reference for " + key)
        headings = re.findall(r"^## (.+)$", limits, re.MULTILINE)
        anchors = [re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-") for h in headings]
        if anchors.count(target[1]) != 1:
            raise ValueError("Missing or ambiguous destination for " + key)
        if len(summary[label][0].split()) < 5 or not pending[key][0].endswith("?"):
            raise ValueError("Missing advice or scenario for " + key)


class PublicDisclosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        cls.evidence = (ROOT / "ACCEPTANCE.md").read_text(encoding="utf-8")
        cls.limits = (ROOT / "docs/limitations.md").read_text(encoding="utf-8")

    def test_public_contract(self):
        validate(self.readme, self.evidence, self.limits)

    def test_each_omission_is_detected(self):
        for key in EXPECTED:
            lines = self.evidence.splitlines(keepends=True)
            locations = [i for i, line in enumerate(lines) if line.startswith("| " + key + " |")]
            self.assertEqual(len(locations), 2)
            for i in locations:
                with self.subTest(risk=key, line=i + 1):
                    with self.assertRaisesRegex(ValueError, "Risk missing"):
                        validate(self.readme, "".join(lines[:i] + lines[i+1:]), self.limits)

    def test_broken_link_is_detected(self):
        broken = self.evidence.replace("limitations.md#recovery-and-history", "limitations.md#absent", 1)
        with self.assertRaisesRegex(ValueError, "destination"):
            validate(self.readme, broken, self.limits)

    def test_advice_cannot_be_replaced_with_a_placeholder(self):
        readme = re.sub(r"(?m)^\| Missing history \| .+$", "| Missing history | TBD |", self.readme)
        with self.assertRaisesRegex(ValueError, "Missing advice"):
            validate(readme, self.evidence, self.limits)


if __name__ == "__main__":
    unittest.main()
