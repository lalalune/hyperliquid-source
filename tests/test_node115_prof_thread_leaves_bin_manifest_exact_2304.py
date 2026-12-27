"""Regression: test_node115_prof_thread_leaves_bin must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_prof_thread_leaves_bin.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_prof_thread_leaves_bin.py', '../../../tools/node115_prof_thread_leaves_bin.py', 'EVIDENCE.md', 'README.md', 'allocatedp.hex', 'allocatedp.objdump.txt', 'bin_remove_head.hex', 'bin_remove_head.objdump.txt', 'bin_remove_tail.hex', 'bin_remove_tail.objdump.txt', 'bin_table_init.hex', 'bin_table_init.objdump.txt', 'deallocated.hex', 'deallocated.objdump.txt', 'lg_prof_sample.hex', 'lg_prof_sample.objdump.txt', 'prof_active.hex', 'prof_active.objdump.txt', 'prof_prefix.hex', 'prof_prefix.objdump.txt', 'record_init.hex', 'record_init.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
