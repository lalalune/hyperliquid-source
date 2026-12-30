"""Regression: test_mid_market_order_builder_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_mid_market_order_builder_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'builder_cases.tsv', 'callers.tsv', 'copy_differences.tsv', 'evidence.json', 'factor_loads.tsv', 'functions.tsv', 'mutations.tsv', 'negative_controls.tsv', 'order_record.tsv', 'tick_cases.tsv']", src)
if __name__ == "__main__":
    unittest.main()
