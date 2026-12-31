"""Regression: test_const_name_flow_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_const_name_flow_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'buckets.tsv', 'cases.tsv', 'controls.tsv', 'coverage.tsv', 'evidence.json', 'measure.json', 'mutants.tsv', 'names.tsv', 'outcomes.tsv', 'stubs.tsv', 'variants.tsv', 'whitespace-table.tsv']", src)
if __name__ == "__main__":
    unittest.main()
