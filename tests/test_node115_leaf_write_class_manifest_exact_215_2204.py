"""Regression: tools/node115_leaf_write_class.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_leaf_write_class.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_leaf_write_class.py', '../../../tools/node115_leaf_write_class.py', 'EVIDENCE.md', 'README.md', 'arenas_create_head.hex', 'arenas_create_head.objdump.txt', 'completion.hex', 'completion.objdump.txt', 'hooks_install_head.hex', 'hooks_install_head.objdump.txt', 'hooks_remove.hex', 'hooks_remove.objdump.txt', 'log_start.hex', 'log_start.objdump.txt', 'log_stop.hex', 'log_stop.objdump.txt', 'prof_active_head.hex', 'prof_active_head.objdump.txt', 'profbyte_clear.hex', 'profbyte_clear.objdump.txt', 'profbyte_latch.hex', 'profbyte_latch.objdump.txt', 'profbyte_set.hex', 'profbyte_set.objdump.txt', 'recheck.log', 'records.json', 'tcache_create_head.hex', 'tcache_create_head.objdump.txt', 'tcache_destroy.hex', 'tcache_destroy.objdump.txt', 'tls_dispatch.hex', 'tls_dispatch.objdump.txt', 'tls_install.hex', 'tls_install.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
