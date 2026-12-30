"""Regression: test_staking_listed_set115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_listed_set115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'constants.tsv', 'controls.tsv', 'evidence.json', 'function-rows.tsv', 'layouts.tsv', 'lazy-rows.tsv', 'listed-keys.tsv', 'measure.json', 'mutations.tsv', 'path.tsv', 'scenarios.tsv', 'stubs.tsv']", src)
if __name__ == "__main__":
    unittest.main()
