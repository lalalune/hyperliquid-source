"""Regression: test_elf_layout_data_w20_cfi_catchup must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_elf_layout_data_w20_cfi_catchup.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'eh_frame.bin', 'hdr.bin', 'offline.log', 'records.tsv', 'register.py', 'summary.json']", src)
        self.assertIn("['README.md', 'entries.tsv', 'hdr.bin', 'offline.log', 'register.py', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
