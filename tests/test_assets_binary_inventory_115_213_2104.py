"""Regression: test_assets_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'assets_moves.py', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moved.tsv', 'moves.tsv', 'offline.log', 'open.tsv', 'operands.json', 'operands.py', 'operands.tsv', 'rebuild.py', 'receiver.py', 'registered.tsv', 'scan.py', 'spec.py', 'state.py', 'state.tsv', 'summary.json', 'targets.tsv', 'unwind.tsv', 'weak.tsv', 'windows.py']", src)
if __name__ == "__main__":
    unittest.main()
