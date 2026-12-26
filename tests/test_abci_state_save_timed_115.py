#!/usr/bin/env python3
"""Regression tests for flag fields read at qword width."""
import importlib.util, os, sys, types, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_cpu = types.ModuleType("decimal_scaled_u64")
_cpu.STACK = 0x800000
_cpu.INPUT = 0x100000
_cpu.Machine = object
sys.modules.setdefault("decimal_scaled_u64", _cpu)
_spec = importlib.util.spec_from_file_location(
    "abci_state_save_timed_115",
    os.path.join(ROOT, "tools", "abci_state_save_timed_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)
CONSTS = dict(rmp=0x1111, indent=0x2222, write_loc=0x3333, fmt=0x4444,
              msg=0x5555, target=0x6666, uw_msg=0x7777, uw_vt=0x8888,
              uw_loc=0x9999)


class FlagWidthTest(unittest.TestCase):
    def test_prep_err_qword_zero_spelling(self):
        # prep_err is a qword case field: 2**64 spells 0, no unwrap.
        case = mod.base_case(b"a", b"a.rmp", prep_err=1 << 64)
        kind, log = mod.model_full(case, CONSTS)
        self.assertEqual(kind, "ret")
        self.assertIn("write", [row[0] for row in log])
        self.assertNotIn("unwrap", [row[0] for row in log])

    def test_oom_qword_zero_spelling(self):
        case = mod.base_case(b"a", b"a.json", oom=1 << 64)
        kind, log = mod.model_full(case, CONSTS)
        self.assertEqual(kind, "ret")
        self.assertIn("ser_json", [row[0] for row in log])

    def test_set_flag_still_unwraps(self):
        case = mod.base_case(b"a", b"a.rmp", write_err=(1 << 64) + 1)
        kind, log = mod.model_full(case, CONSTS)
        self.assertEqual(kind, "unwrap")
        self.assertIn("unwrap", [row[0] for row in log])


if __name__ == "__main__":
    unittest.main()
