"""Regression: test_node_runtime_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'calls.tsv', 'data.tsv', 'decisions.tsv', 'facts.py', 'fields.tsv', 'inventory.tsv', 'measure.json', 'moves.tsv', 'node_runtime_checks.py', 'node_runtime_inventory.py', 'node_runtime_measure.py', 'node_runtime_operands.py', 'offline.log', 'open.tsv', 'operands-counts.json', 'operands-evidence.json.xz', 'operands.tsv', 'reuse.tsv', 'summary.json', 'undecided.tsv', 'unwind.tsv', 'weak.tsv']", src)
if __name__ == "__main__":
    unittest.main()
