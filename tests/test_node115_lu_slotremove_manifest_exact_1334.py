"""Regression: test_node115_lu_slotremove must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_slotremove.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_slotremove.py', '../../../tests/test_node115_lu_slotremove_identity.py', '../../../tools/node115_lu_slotremove.py', 'EVIDENCE.md', 'README.md', 'records.json', 'rm_entry.hex', 'rm_entry.objdump.txt', 'rm_head.hex', 'rm_head.objdump.txt', 'rm_nonhead.hex', 'rm_nonhead.objdump.txt', 'rm_relink.hex', 'rm_relink.objdump.txt', 'rm_signum.hex', 'rm_signum.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
