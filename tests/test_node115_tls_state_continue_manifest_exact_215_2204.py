"""Regression: tools/node115_tls_state_continue.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_tls_state_continue.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_tls_state_continue.py', '../../../tools/node115_tls_state_continue.py', 'EVIDENCE.md', 'README.md', 'config_debug.hex', 'config_debug.objdump.txt', 'destructor_reg.hex', 'destructor_reg.objdump.txt', 'disable_slow.hex', 'disable_slow.objdump.txt', 'enable_slow_head.hex', 'enable_slow_head.objdump.txt', 'interval_read.hex', 'interval_read.objdump.txt', 'list_insert.hex', 'list_insert.objdump.txt', 'list_reset.hex', 'list_reset.objdump.txt', 'opt_abort.hex', 'opt_abort.objdump.txt', 'prof_thread_active_init.hex', 'prof_thread_active_init.objdump.txt', 'records.json', 'tcache_flush.hex', 'tcache_flush.objdump.txt', 'teardown_gate_head.hex', 'teardown_gate_head.objdump.txt', 'thread_active_init_setter_head.hex', 'thread_active_init_setter_head.objdump.txt', 'tls_state_refresh.hex', 'tls_state_refresh.objdump.txt', 'util_query.hex', 'util_query.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
