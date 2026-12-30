"""Regression: tools/node115_lu_opt_groups42_46_leaves.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_lu_opt_groups42_46_leaves.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_lu_opt_groups42_46_leaves.py', '../../../tools/node115_lu_opt_groups42_46_leaves.py', 'EVIDENCE.md', 'README.md', 'lg_tcache_flush_large_div.hex', 'lg_tcache_flush_large_div.objdump.txt', 'lg_tcache_flush_small_div.hex', 'lg_tcache_flush_small_div.objdump.txt', 'records.json', 'tcache_gc_delay_bytes.hex', 'tcache_gc_delay_bytes.objdump.txt', 'tcache_gc_incr_bytes.hex', 'tcache_gc_incr_bytes.objdump.txt', 'thp.hex', 'thp.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
