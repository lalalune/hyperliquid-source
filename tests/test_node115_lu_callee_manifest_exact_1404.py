"""Regression: test_node115_lu_callee must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_callee.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_callee.py', '../../../tests/test_node115_lu_callee_identity.py', '../../../tools/node115_lu_callee.py', 'EVIDENCE.md', 'README.md', 'base_gate.hex', 'base_gate.objdump.txt', 'callee_mode.hex', 'callee_mode.objdump.txt', 'callee_stats.hex', 'callee_stats.objdump.txt', 'callee_tail.hex', 'callee_tail.objdump.txt', 'loop_call.hex', 'loop_call.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
