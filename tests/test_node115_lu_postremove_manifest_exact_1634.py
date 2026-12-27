"""Regression: test_node115_lu_postremove must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_postremove.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_postremove.py', '../../../tests/test_node115_lu_postremove_identity.py', '../../../tools/node115_lu_postremove.py', 'EVIDENCE.md', 'README.md', 'records.json', 'tj_bitmap.hex', 'tj_bitmap.objdump.txt', 'tj_entry.hex', 'tj_entry.objdump.txt', 'tj_head.hex', 'tj_head.objdump.txt', 'tj_size.hex', 'tj_size.objdump.txt', 'tj_unlink.hex', 'tj_unlink.objdump.txt', 'tj_zero.hex', 'tj_zero.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
