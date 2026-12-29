"""Regression: test_node115_lu_driver must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_driver.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_driver.py', '../../../tests/test_node115_lu_driver_identity.py', '../../../tools/node115_lu_driver.py', 'EVIDENCE.md', 'README.md', 'dr_call1.hex', 'dr_call1.objdump.txt', 'dr_call2.hex', 'dr_call2.objdump.txt', 'dr_call3.hex', 'dr_call3.objdump.txt', 'dr_entry.hex', 'dr_entry.objdump.txt', 'dr_gate.hex', 'dr_gate.objdump.txt', 'dr_lock2.hex', 'dr_lock2.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
