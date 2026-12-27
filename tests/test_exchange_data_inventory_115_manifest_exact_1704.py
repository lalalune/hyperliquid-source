"""Regression: test_exchange_data_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_exchange_data_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'data-inventory.tsv', 'data_inventory.py', 'describe/build.sh', 'describe/extract.py', 'describe/previous.json', 'describe/select.py', 'describe/symbols.json', 'describe2/build.sh', 'describe2/extract.py', 'describe2/previous.json', 'describe2/select.py', 'describe2/symbols.json', 'link-data.json', 'link_data.py', 'offline.log', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
