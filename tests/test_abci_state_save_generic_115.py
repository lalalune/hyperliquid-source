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
    "abci_state_save_generic_115",
    os.path.join(ROOT, "tools", "abci_state_save_generic_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)
CONSTS = {"rmp": 0x1111, "indent": 0x2222}


class FlagWidthTest(unittest.TestCase):
    def test_fmt_err_qword_zero_spelling(self):
        # fmt_err is a qword case field: 2**64 spells 0, no error arm.
        case = mod.save_case(b"a", b"a.rmp", fmt_err=1 << 64)
        kind, log, rax = mod.model_save(mod.SAVE_A, case, CONSTS)
        self.assertEqual((kind, rax), ("ret", 0))
        self.assertIn("write", [row[0] for row in log])
        self.assertNotIn("err_b", [row[0] for row in log])

    def test_oom_qword_zero_spelling(self):
        case = mod.save_case(b"a", b"a.json", oom=1 << 64)
        kind, log, rax = mod.model_save(mod.SAVE_A, case, CONSTS)
        self.assertEqual((kind, rax), ("ret", 0))
        self.assertIn("ser_json", [row[0] for row in log])

    def test_set_flag_still_takes_error_arm(self):
        case = mod.save_case(b"a", b"a.rmp", fmt_err=(1 << 64) + 1)
        kind, log, rax = mod.model_save(mod.SAVE_A, case, CONSTS)
        self.assertEqual(rax, mod.ERR_B_RET)
        self.assertIn("err_b", [row[0] for row in log])


if __name__ == "__main__":
    unittest.main()
