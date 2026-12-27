"""Regression: test_node115_lu_giveback must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_giveback.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_giveback.py', '../../../tests/test_node115_lu_giveback_identity.py', '../../../tools/node115_lu_giveback.py', 'EVIDENCE.md', 'README.md', 'gb_call.hex', 'gb_call.objdump.txt', 'gb_entry.hex', 'gb_entry.objdump.txt', 'gb_size.hex', 'gb_size.objdump.txt', 'gb_slot.hex', 'gb_slot.objdump.txt', 'gb_tail.hex', 'gb_tail.objdump.txt', 'gb_zero.hex', 'gb_zero.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
