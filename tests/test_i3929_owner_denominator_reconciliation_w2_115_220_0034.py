"""Regression: test_i3929_owner_denominator_reconciliation_w2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3929_owner_denominator_reconciliation_w2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'offline.log', 'per-component.tsv', 'reconcile.py', 'reconciliation.json']", src)
if __name__ == "__main__":
    unittest.main()
