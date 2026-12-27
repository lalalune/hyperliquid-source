"""Regression: test_node115_write_surface must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_write_surface.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_write_surface.py', '../../../tools/node115_write_surface.py', 'EVIDENCE.md', 'README.md', 'epoch_head.hex', 'epoch_head.objdump.txt', 'fmt_entry.hex', 'fmt_entry.objdump.txt', 'init_entry.hex', 'init_entry.objdump.txt', 'peak_reset.hex', 'peak_reset.objdump.txt', 'pred_entry.hex', 'pred_entry.objdump.txt', 'pred_flag0.hex', 'pred_flag0.objdump.txt', 'pred_flag1.hex', 'pred_flag1.objdump.txt', 'pred_thunk.hex', 'pred_thunk.objdump.txt', 'prof_dump.hex', 'prof_dump.objdump.txt', 'prof_reset.hex', 'prof_reset.objdump.txt', 'records.json', 'reqinit_flag2.hex', 'reqinit_flag2.objdump.txt', 'tcache_flush.hex', 'tcache_flush.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
