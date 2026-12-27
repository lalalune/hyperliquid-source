"""Regression: test_transport_relocations_final_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_relocations_final_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'comparison.json', 'contradicted.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'witnesses.json']", src)
        self.assertIn("['README.md', 'engine.py', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
