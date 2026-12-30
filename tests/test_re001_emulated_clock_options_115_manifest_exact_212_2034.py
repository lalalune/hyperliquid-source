"""Regression: research/work-items/RE-001-emulated-clock-options-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-emulated-clock-options-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-6025820.txt', 'fn-6025850.txt', 'fn-6025880.txt', 'fn-60258b0.txt', 'fn-6025b40.txt', 'fn-6025e50.txt', 'fn-6025eb0.txt', 'fn-6026100.txt', 'fn-6026ad0.txt', 'fn-6026ba0.txt', 'fn-6029d10.txt', 'fn-602e4c0.txt', 'fn-61d1480.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'maps.tsv', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
