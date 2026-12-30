"""Regression: research/work-items/RE-001-rvalue-string-concat-5ab60-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-rvalue-string-concat-5ab60-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'caller_sites.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'growth.cpp', 'main.txt', 'offline.log', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
