"""Regression: test_consensus_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_consensus_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'anchors.tsv', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'earlier.tsv', 'features.py', 'gate.json', 'gate.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'operands.tsv', 'reuse.tsv', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'unwind-open.tsv', 'unwind.tsv', 'weak.tsv']", src)
if __name__ == "__main__":
    unittest.main()
