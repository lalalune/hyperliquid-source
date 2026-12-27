"""Regression: test_fees_tagged_relocations_final_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_fees_tagged_relocations_final_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'comparison.json', 'content.json', 'contradicted.json', 'offline.log', 'origins.json', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'texts.json', 'windows.json', 'witnesses.json']", src)

if __name__ == "__main__":
    unittest.main()
