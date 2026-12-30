"""Regression: test_consensus_round_floor_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_consensus_round_floor_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callers.tsv', 'cases.tsv', 'controls.tsv', 'coverage.tsv', 'evidence.json', 'flaws.tsv', 'functions.tsv', 'gates.tsv', 'layouts.tsv', 'measure.json', 'mutations.tsv', 'outcomes.tsv', 'stubs.tsv']", src)
if __name__ == "__main__":
    unittest.main()
