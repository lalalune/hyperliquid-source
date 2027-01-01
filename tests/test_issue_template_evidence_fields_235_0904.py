"""The research issue template must ask for the required evidence fields.

CONTRIBUTING.md requires an evidence packet (target SHA-256/release,
source and reference revisions, addresses and coordinate system, tool
versions, exact commands, observations, separated inferences, negative
controls, limitations, next step), validation outcomes, and the exact
provider/model/client disclosure for agent work. The issue template
asked for none of those, so issues opened from it routinely lacked the
fields maintainers need to accept or claim the work.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class IssueTemplateEvidenceFields(unittest.TestCase):
    def test_template_asks_for_evidence_packet(self):
        template = (
            ROOT / ".github/ISSUE_TEMPLATE/research.md"
        ).read_text(encoding="utf-8")
        self.assertIn("## Evidence packet", template)
        for field in (
            "SHA-256",
            "coordinate system",
            "tool",
            "exact commands",
            "negative",
            "limitations",
        ):
            self.assertIn(field, template)

    def test_template_asks_for_validation_and_disclosure(self):
        template = (
            ROOT / ".github/ISSUE_TEMPLATE/research.md"
        ).read_text(encoding="utf-8")
        self.assertIn("## Validation", template)
        self.assertIn("## Disclosure", template)
        for field in ("Provider:", "Model:", "Client:"):
            self.assertIn(field, template)


if __name__ == "__main__":
    unittest.main()
