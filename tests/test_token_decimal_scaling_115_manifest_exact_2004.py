"""Regression: test_token_decimal_scaling_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_token_decimal_scaling_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'call_sites.tsv', 'callees.tsv', 'cases.tsv', 'controls.tsv', 'locations.tsv', 'measure.json', 'outcomes.tsv', 'scale_by_difference.tsv', 'scaler_by_exponent.tsv']", src)
if __name__ == "__main__":
    unittest.main()
