"""Regression: test_elf_layout_data_w14_cfi_synth must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_elf_layout_data_w14_cfi_synth.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'cfi.py', 'eh_frame.bin', 'hdr.bin', 'offline.log', 'README.md', 'records.tsv', 'register.py', 'summary.json'}", src)

if __name__ == "__main__":
    unittest.main()
