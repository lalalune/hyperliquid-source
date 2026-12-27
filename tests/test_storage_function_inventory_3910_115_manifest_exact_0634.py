"""Regression: test_storage_function_inventory_3910_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_storage_function_inventory_3910_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'inventory.py', 'verify.py', 'checks.py', 'inventory.tsv', 'summary.json', 'closure-bodies.tsv', 'typed-callees.tsv', 'offline.log', 'recount.log'}", src)

if __name__ == "__main__":
    unittest.main()
