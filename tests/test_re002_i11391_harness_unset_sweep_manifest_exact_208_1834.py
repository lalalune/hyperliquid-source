"""Regression: research/work-items/RE-002-i11391-harness-unset-sweep/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11391-harness-unset-sweep/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'harnesses.json', 'records.json', 'report.py', 'results.json', 'sweep.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
