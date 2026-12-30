"""Regression: research/work-items/RE-001-drain-append-527a0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-drain-append-527a0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'guard.txt', 'main.txt', 'records.json', 'relocations.txt', 'site-5d5ff37.txt', 'site-5edc0e7.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
