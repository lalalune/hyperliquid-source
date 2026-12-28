"""Regression: test_node115_lu_record_reset must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_record_reset.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_record_reset.py', '../../../tests/test_node115_lu_record_reset_identity.py', '../../../tools/node115_lu_record_reset.py', 'EVIDENCE.md', 'README.md', 'records.json', 'wk_copy.hex', 'wk_copy.objdump.txt', 'wk_entry.hex', 'wk_entry.objdump.txt', 'wk_tail.hex', 'wk_tail.objdump.txt', 'wk_zero.hex', 'wk_zero.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
