"""Regression: test_twin_entry_sum_getters_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_twin_entry_sum_getters_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'getter_a_0x5eec290.objdump', 'getter_b_0x5eec300.objdump', 'leaf_0x5dd3570.objdump', 'records.json', 'relocations.txt', 'tests/test_twin_entry_sum_getters_115.py', 'tools/twin_entry_sum_getters_115.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
