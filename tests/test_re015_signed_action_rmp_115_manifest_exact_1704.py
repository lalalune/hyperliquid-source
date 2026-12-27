"""Regression: test_re015_signed_action_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re015_signed_action_rmp_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'field-helpers-abstraction-table.tsv', 'field-helpers-cases-sample.tsv', 'field-helpers-controls.tsv', 'field-helpers-coverage.tsv', 'field-helpers-helpers.tsv', 'field-helpers-summary.json', 'flow-bodies.tsv', 'flow-cases-sample.tsv', 'flow-controls.tsv', 'flow-coverage.tsv', 'flow-summary.json', 'newtype-tuples-bodies.tsv', 'newtype-tuples-cases-sample.tsv', 'newtype-tuples-controls.tsv', 'newtype-tuples-coverage.tsv', 'newtype-tuples-summary.json', 'signed-action-bodies.tsv', 'signed-action-cases-sample.tsv', 'signed-action-controls.tsv', 'signed-action-coverage.tsv', 'signed-action-fields.tsv', 'signed-action-summary.json', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
