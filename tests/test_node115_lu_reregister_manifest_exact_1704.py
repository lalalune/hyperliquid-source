"""Regression: test_node115_lu_reregister must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_reregister.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_reregister.py', '../../../tests/test_node115_lu_reregister_identity.py', '../../../tools/node115_lu_reregister.py', 'EVIDENCE.md', 'README.md', 'records.json', 'rg_200.hex', 'rg_200.objdump.txt', 'rg_entry.hex', 'rg_entry.objdump.txt', 'rg_insert.hex', 'rg_insert.objdump.txt', 'rg_remove.hex', 'rg_remove.objdump.txt', 'rg_slot.hex', 'rg_slot.objdump.txt', 'rg_tail.hex', 'rg_tail.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
