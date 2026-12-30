"""Regression: research/work-items/RE-001-pipeline-dispatch-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-pipeline-dispatch-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'main.txt', 'records.json', 'relocations.txt', 'site-5f956ab.txt', 'site-5f973b5.txt', 'site-5fa01f1.txt', 'site-5fa600e.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
