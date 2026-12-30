"""Regression: test_info_api_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_info_api_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.py', 'differences.tsv', 'features.py', 'glue.py', 'inventory.py', 'inventory.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'scan.py', 'summary.json', 'tables.json', 'tables.py', 'tables/build.sh', 'tables/probe.rs', 'unwind.tsv', 'weak.tsv']", src)
if __name__ == "__main__":
    unittest.main()
