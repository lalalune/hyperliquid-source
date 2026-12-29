"""Regression: test_node115_lu_context_reset must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_context_reset.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_context_reset.py', '../../../tests/test_node115_lu_context_reset_identity.py', '../../../tools/node115_lu_context_reset.py', 'EVIDENCE.md', 'README.md', 'records.json', 'rs_entry.hex', 'rs_entry.objdump.txt', 'rs_loop.hex', 'rs_loop.objdump.txt', 'rs_zero1.hex', 'rs_zero1.objdump.txt', 'rs_zero2.hex', 'rs_zero2.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
