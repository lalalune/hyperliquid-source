"""Regression: tools/node115_lu_opt_groups47_51_53_54_55_leaves.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_lu_opt_groups47_51_53_54_55_leaves.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_lu_opt_groups47_51_53_54_55_leaves.py', '../../../tools/node115_lu_opt_groups47_51_53_54_55_leaves.py', 'EVIDENCE.md', 'README.md', 'lg_extent_max_active_fit.hex', 'lg_extent_max_active_fit.objdump.txt', 'lg_prof_interval.hex', 'lg_prof_interval.objdump.txt', 'prof_final.hex', 'prof_final.objdump.txt', 'prof_gdump.hex', 'prof_gdump.objdump.txt', 'prof_thread_active_init.hex', 'prof_thread_active_init.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
