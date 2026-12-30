"""Regression: test_bridge_shared_rows_relocations_final_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_shared_rows_relocations_final_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'comparison.json', 'contradicted.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'rows.txt', 'texts.py', 'witnesses.json']", src)
if __name__ == "__main__":
    unittest.main()
