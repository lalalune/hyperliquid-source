"""Regression: research/work-items/RE-001-teardown-pair-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-teardown-pair-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'main-clear.txt', 'main-release.txt', 'records.json', 'relocations.txt', 'site-cleanup.txt', 'site-landing.txt', 'site-loop.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
