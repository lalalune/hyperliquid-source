"""Regression: research/work-items/RE-001-map-serializer-7630-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-map-serializer-7630-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-6097630.objdump.txt', 'fn-6098510.objdump.txt', 'fn-60985e0.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
