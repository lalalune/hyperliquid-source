"""Regression: test_node115_lu_classmin must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_classmin.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_classmin.py', '../../../tests/test_node115_lu_classmin_identity.py', '../../../tools/node115_lu_classmin.py', 'EVIDENCE.md', 'README.md', 'cm_build.hex', 'cm_build.objdump.txt', 'cm_entry.hex', 'cm_entry.objdump.txt', 'cm_fetch.hex', 'cm_fetch.objdump.txt', 'cm_give.hex', 'cm_give.objdump.txt', 'cm_ret.hex', 'cm_ret.objdump.txt', 'cm_take.hex', 'cm_take.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
