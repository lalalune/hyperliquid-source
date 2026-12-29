"""Regression: test_re16_state_load_chain115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re16_state_load_chain115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'calls.tsv', 'cases.tsv', 'constants.json', 'flow.tsv', 'instructions.tsv', 'measure.json', 'negative-controls.tsv', 'outcome-classes.tsv', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
