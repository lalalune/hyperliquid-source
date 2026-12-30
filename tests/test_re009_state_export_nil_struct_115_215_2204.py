"""Regression: test_re009_state_export_nil_struct_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re009_state_export_nil_struct_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.tsv', 'cases-sample.tsv', 'controls.tsv', 'coverage.tsv', 'equivalents.tsv', 'measure.json', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
