"""Regression: test_node115_lu_gate must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_gate.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_gate.py', '../../../tests/test_node115_lu_gate_identity.py', '../../../tools/node115_lu_gate.py', 'EVIDENCE.md', 'README.md', 'gt_drain.hex', 'gt_drain.objdump.txt', 'gt_entry.hex', 'gt_entry.objdump.txt', 'gt_fail.hex', 'gt_fail.objdump.txt', 'gt_main.hex', 'gt_main.objdump.txt', 'gt_post.hex', 'gt_post.objdump.txt', 'gt_setup.hex', 'gt_setup.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
