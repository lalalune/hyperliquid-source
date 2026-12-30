"""Regression: test_decimal_from_f64_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_decimal_from_f64_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'caller_cases.tsv', 'calls.tsv', 'controls.tsv', 'coverage.tsv', 'kernel_cases.tsv', 'measure.json']", src)
if __name__ == "__main__":
    unittest.main()
