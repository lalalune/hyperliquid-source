"""Regression: test_i11363_rela_dyn_rust_forward_w4_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i11363_rela_dyn_rust_forward_w4_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'predict.py', 'rela.bin', 'relocations.tsv', 'summary.json', 'offline.log'}", src)

if __name__ == "__main__":
    unittest.main()
