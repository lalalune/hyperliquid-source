"""Regression: test_orderbook_i3915_data_inventory_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_orderbook_i3915_data_inventory_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'coverage.log', 'coverage.py', 'coverage.tsv', 'data.py', 'data.tsv', 'offline.log', 'README.md', 'records.json', 'slots.log', 'slots.py', 'slots.tsv'}", src)

if __name__ == "__main__":
    unittest.main()
