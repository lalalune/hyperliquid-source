"""Regression: tools/node115_leaf_write_next.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_leaf_write_next.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_leaf_write_next.py', '../../../tools/node115_leaf_write_next.py', 'EVIDENCE.md', 'README.md', 'arenas_create_head.hex', 'arenas_create_head.objdump.txt', 'fn_ed870.hex', 'fn_ed870.objdump.txt', 'fn_eec10.hex', 'fn_eec10.objdump.txt', 'hooks_backtrace_head.hex', 'hooks_backtrace_head.objdump.txt', 'hooks_profdump_head.hex', 'hooks_profdump_head.objdump.txt', 'hooks_safety.hex', 'hooks_safety.objdump.txt', 'opt_leak_name.hex', 'opt_leak_name.objdump.txt', 'opt_leak_true.hex', 'opt_leak_true.objdump.txt', 'opt_leak_value.hex', 'opt_leak_value.objdump.txt', 'opt_prof_dispatch.hex', 'opt_prof_dispatch.objdump.txt', 'opt_prof_true.hex', 'opt_prof_true.objdump.txt', 'prof_active.hex', 'prof_active.objdump.txt', 'prof_gdump.hex', 'prof_gdump.objdump.txt', 'prof_interval_head.hex', 'prof_interval_head.objdump.txt', 'prof_name_core.hex', 'prof_name_core.objdump.txt', 'records.json', 'tcache_enabled.hex', 'tcache_enabled.objdump.txt', 'tls_helper_core.hex', 'tls_helper_core.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
