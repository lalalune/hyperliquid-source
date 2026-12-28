"""record_contradiction must not leave a corrupted registry on bad input."""
import importlib.util
import json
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


class RecordContradictionAtomicTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hl-qcp-atomic-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / "research/questions",
                        self.root / "research/questions")
        for relative in ("provenance/artifacts.json",
                         "research/components.json"):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        self.path = (self.root / "research/questions"
                     / "qcp-root-selector.json")
        self.before = self.path.read_bytes()

    def record(self, **overrides):
        kwargs = {
            "url": f"{REPO_BASE}/pull/5088",
            "summary": "Caller-level challenge.",
            "against_review_url": f"{REPO_BASE}/pull/5584",
        }
        kwargs.update(overrides)
        return REGISTRY.record_contradiction(
            self.root, "qcp-root-selector", **kwargs)

    def test_invalid_url_leaves_registry_unchanged(self):
        with self.assertRaises(ValueError):
            self.record(url="https://example.com/not-a-pr")
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(len(REGISTRY.load_questions(self.root)), 5)

    def test_blank_summary_leaves_registry_unchanged(self):
        with self.assertRaises(ValueError):
            self.record(summary="  ")
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(len(REGISTRY.load_questions(self.root)), 5)

    def test_valid_contradiction_still_records(self):
        self.record()
        row = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(len(row["contradictions"]), 1)
        self.assertEqual(row["contradictions"][0]["status"], "open")


if __name__ == "__main__":
    unittest.main()
