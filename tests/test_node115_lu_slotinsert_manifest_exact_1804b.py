"""Regression: test_node115_lu_slotinsert must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_slotinsert.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_slotinsert.py', '../../../tests/test_node115_lu_slotinsert_identity.py', '../../../tools/node115_lu_slotinsert.py', 'EVIDENCE.md', 'README.md', 'records.json', 'si_before.hex', 'si_before.objdump.txt', 'si_cmp.hex', 'si_cmp.objdump.txt', 'si_entry.hex', 'si_entry.objdump.txt', 'si_merge.hex', 'si_merge.objdump.txt', 'si_splice.hex', 'si_splice.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
