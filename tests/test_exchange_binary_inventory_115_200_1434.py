"""Regression: test_exchange_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_exchange_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'audit.json', 'audit.py', 'bar.json', 'bar.py', 'callees.tsv', 'calls.tsv', 'data.tsv', 'evidence.json.xz', 'exchange_checks.py', 'exchange_inventory.py', 'fields.tsv', 'inventory.tsv', 'moves.tsv', 'offline.log', 'open.tsv', 'operands-open.tsv', 'operands.tsv.xz', 'registered-near.tsv', 'reuse.tsv', 'review.tsv', 'summary.json', 'undecided.tsv', 'unwind.tsv']", src)
if __name__ == "__main__":
    unittest.main()
