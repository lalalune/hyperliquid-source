"""Regression: test_elf_data_i11363_dec25_w2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_elf_data_i11363_dec25_w2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'builds.tsv', 'cargo_shim.py', 'harvest.py', 'lsda.bin', 'offline.log', 'records.tsv', 'register.py', 'replay.py', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
