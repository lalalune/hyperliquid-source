"""Regression: test_node115_lu_classmerge must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_classmerge.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_classmerge.py', '../../../tests/test_node115_lu_classmerge_identity.py', '../../../tools/node115_lu_classmerge.py', 'EVIDENCE.md', 'README.md', 'cs_entry.hex', 'cs_entry.objdump.txt', 'cs_final.hex', 'cs_final.objdump.txt', 'cs_loop.hex', 'cs_loop.objdump.txt', 'cs_pair.hex', 'cs_pair.objdump.txt', 'cs_phaseb.hex', 'cs_phaseb.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
