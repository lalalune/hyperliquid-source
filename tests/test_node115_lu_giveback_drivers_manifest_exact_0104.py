"""Regression: test_node115_lu_giveback_drivers must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_giveback_drivers.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_giveback_drivers.py', '../../../tests/test_node115_lu_giveback_drivers_identity.py', '../../../tools/node115_lu_giveback_drivers.py', 'EVIDENCE.md', 'README.md', 'gbA_site1.hex', 'gbA_site1.objdump.txt', 'gbA_tail.hex', 'gbA_tail.objdump.txt', 'gbB_site.hex', 'gbB_site.objdump.txt', 'gbD_site.hex', 'gbD_site.objdump.txt', 'gbD_tail.hex', 'gbD_tail.objdump.txt', 'records.json', 'review-scope.json']", src)
if __name__ == "__main__":
    unittest.main()
