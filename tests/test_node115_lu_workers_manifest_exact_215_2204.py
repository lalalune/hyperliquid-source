"""Regression: tools/node115_lu_workers.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_lu_workers.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_lu_workers.py', '../../../tools/node115_lu_workers.py', 'EVIDENCE.md', 'README.md', 'callee_gate.hex', 'callee_gate.objdump.txt', 'records.json', 'wA_call.hex', 'wA_call.objdump.txt', 'wA_gate.hex', 'wA_gate.objdump.txt', 'wA_mode.hex', 'wA_mode.objdump.txt', 'wB_head.hex', 'wB_head.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
