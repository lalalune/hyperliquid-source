"""Regression: test_node115_lu_wait_callers must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_wait_callers.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_wait_callers.py', '../../../tests/test_node115_lu_wait_callers_identity.py', '../../../tools/node115_lu_wait_callers.py', 'EVIDENCE.md', 'README.md', 'g_wait.hex', 'g_wait.objdump.txt', 'r18_try.hex', 'r18_try.objdump.txt', 'r18_wait.hex', 'r18_wait.objdump.txt', 'r28_wait.hex', 'r28_wait.objdump.txt', 'r38_try.hex', 'r38_try.objdump.txt', 'r38_wait.hex', 'r38_wait.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
