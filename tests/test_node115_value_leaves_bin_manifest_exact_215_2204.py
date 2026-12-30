"""Regression: tools/node115_value_leaves_bin.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_value_leaves_bin.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_value_leaves_bin.py', '../../../tools/node115_value_leaves_bin.py', 'EVIDENCE.md', 'README.md', 'bin_getcreate.hex', 'bin_getcreate.objdump.txt', 'bin_init.hex', 'bin_init.objdump.txt', 'config_stats.hex', 'config_stats.objdump.txt', 'gate_ctx68.hex', 'gate_ctx68.objdump.txt', 'interval_consume.hex', 'interval_consume.objdump.txt', 'opt_prof.hex', 'opt_prof.objdump.txt', 'opt_tcache.hex', 'opt_tcache.objdump.txt', 'records.json', 'stats_allocated.hex', 'stats_allocated.objdump.txt', 'teardown_slot88.hex', 'teardown_slot88.objdump.txt', 'teardown_slot90.hex', 'teardown_slot90.objdump.txt', 'teardown_stub.hex', 'teardown_stub.objdump.txt', 'thread_allocated.hex', 'thread_allocated.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
