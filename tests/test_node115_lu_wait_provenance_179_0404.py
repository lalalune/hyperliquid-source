"""Regression: test_node115_lu_wait_provenance.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_wait_provenance.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_wait_provenance.py', '../../../tests/test_node115_lu_wait_provenance_identity.py', '../../../tools/node115_lu_wait_provenance.py', 'EVIDENCE.md', 'README.md', 'pv_glob_wait.hex', 'pv_glob_wait.objdump.txt', 'pv_loop_calc.hex', 'pv_loop_calc.objdump.txt', 'pv_loop_wait.hex', 'pv_loop_wait.objdump.txt', 'pv_ptr_load.hex', 'pv_ptr_load.objdump.txt', 'pv_ptr_wait.hex', 'pv_ptr_wait.objdump.txt', 'pv_triple.hex', 'pv_triple.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
