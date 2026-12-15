"""A rejected contradiction must not leave the question registry invalid."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "question_registry", ROOT / "tools/question_registry.py")
REGISTRY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REGISTRY)
REPO_BASE = "https://github.com/lalalune/hyperliquid-source"


class ContradictionAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hl-qcp-atomic-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / "research/questions", self.root / "research/questions")
        for relative in ("provenance/artifacts.json", "research/components.json"):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        self.path = self.root / "research/questions/qcp-root-selector.json"
        self.original = self.path.read_bytes()

    def record(self, **overrides):
        kwargs = {
            "url": f"{REPO_BASE}/pull/5088",
            "summary": "Caller-level challenge to selector mask interpretation.",
            "against_review_url": f"{REPO_BASE}/pull/5584",
        }
        kwargs.update(overrides)
        return REGISTRY.record_contradiction(
            self.root, "qcp-root-selector", **kwargs)

    def test_invalid_url_is_rejected_without_touching_the_record(self):
        with self.assertRaisesRegex(ValueError, "invalid contradiction entry"):
            self.record(url="https://example.invalid/pull/5088")
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(len(REGISTRY.load_questions(self.root)), 5)

    def test_blank_summary_is_rejected_without_touching_the_record(self):
        with self.assertRaisesRegex(ValueError, "invalid contradiction entry"):
            self.record(summary="  ")
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(len(REGISTRY.load_questions(self.root)), 5)

    def test_valid_contradiction_is_still_recorded(self):
        questions = {row["question_id"]: row for row in self.record()}
        contradictions = questions["qcp-root-selector"]["contradictions"]
        self.assertEqual(len(contradictions), 1)
        self.assertEqual(contradictions[0]["status"], "open")
        self.assertEqual(
            questions["qcp-root-selector"]["evidence_status"], "reviewed")


if __name__ == "__main__":
    unittest.main()
