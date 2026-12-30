"""Regression: test_fees_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'anchors.tsv', 'decisions.tsv', 'features.py', 'fees.tsv', 'fees_inventory.py', 'offline.log', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'to-match.tsv']", src)
if __name__ == "__main__":
    unittest.main()
