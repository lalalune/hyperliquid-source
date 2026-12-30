"""Regression: test_orderbook_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_orderbook_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'calls.tsv', 'counts.json', 'data.tsv', 'decide.py', 'evidence.json.xz', 'fields.tsv', 'findings.tsv.xz', 'inventory.tsv', 'measure.json', 'measure.py', 'notable.tsv', 'ob_checks.py', 'ob_placed.py', 'ob_spec.py', 'offline.log', 'open.tsv', 'operands.py', 'placed.tsv', 'proposals.tsv', 'reuse.tsv', 'summary.json', 'unwind.tsv']", src)
if __name__ == "__main__":
    unittest.main()
