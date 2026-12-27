"""Regression: test_foundation_i3906_relocations_wave2_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_foundation_i3906_relocations_wave2_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'comparison.json', 'inputs.json', 'placed.bin', 'rebuild.py', 'rejected.bin'}", src)

if __name__ == "__main__":
    unittest.main()
