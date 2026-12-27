"""Regression: test_risk_function_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_function_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'calltargets.py', 'calltargets.tsv', 'inventory.tsv', 'inventory_v2.py', 'inventory_v2.tsv', 'offline.log', 'recount.py', 'recount.tsv', 'unwind_gap.py', 'unwind_gap.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
