"""Regression: test_l1_shared_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'inventory.tsv', 'l1_shared_inventory.py', 'l1_shared_moves.py', 'measure.json', 'measure.py', 'moved.tsv', 'moves.tsv', 'offline.log', 'on-hold.tsv', 'open.tsv', 'operands.tsv', 'peer-yes.tsv', 'registered-near.tsv', 'scan.py', 'shapes.py', 'spec.py', 'summary.json', 'undecided.tsv', 'unwind.tsv']", src)
if __name__ == "__main__":
    unittest.main()
