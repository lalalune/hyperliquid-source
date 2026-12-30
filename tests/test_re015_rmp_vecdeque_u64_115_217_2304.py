"""Regression: test_re015_rmp_vecdeque_u64_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re015_rmp_vecdeque_u64_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.tsv', 'cases-sample.tsv', 'chain-cases-sample.tsv', 'chains.tsv', 'controls.tsv', 'coverage.tsv', 'measure.json', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
