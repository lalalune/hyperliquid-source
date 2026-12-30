"""Regression: test_re010_action_msgpack_number_identifier_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re010_action_msgpack_number_identifier_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cases.tsv', 'constants.tsv', 'copies.tsv', 'coverage.tsv', 'insns.tsv', 'mutants.tsv', 'summary.json', 'tables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
