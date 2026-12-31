"""Regression: test_bridge_state_serializer_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_state_serializer_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callee-roles.tsv', 'cases-sample.tsv', 'functions.tsv', 'instructions.tsv', 'key-literals.tsv', 'measure.json', 'negative-controls.tsv', 'paths.tsv', 'ring-classes.tsv', 'ring-descriptors.tsv', 'state-accesses.tsv', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
