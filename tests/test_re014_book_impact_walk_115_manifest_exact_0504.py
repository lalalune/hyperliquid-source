"""Regression: test_re014_book_impact_walk_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re014_book_impact_walk_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'branches.tsv', 'cases-next-sample.tsv', 'cases-scale-sample.tsv', 'cases-walk-sample.tsv', 'controls.tsv', 'coverage.tsv', 'field-offsets.tsv', 'field-rules.tsv', 'locations.tsv', 'measure.json', 'mutants.tsv', 'outcome-classes.tsv', 'pins.tsv']", src)
if __name__ == "__main__":
    unittest.main()
