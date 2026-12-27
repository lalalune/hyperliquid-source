"""Regression: test_twap_advance_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_twap_advance_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callees.tsv', 'cases.tsv', 'constants.tsv', 'controls.tsv', 'copies.tsv', 'copy_differences.tsv', 'evidence.json', 'measure.json', 'mutants.tsv', 'outcomes.tsv', 'stubs.tsv', 'variants.tsv']", src)
if __name__ == "__main__":
    unittest.main()
