"""AF must be poisoned after AND/OR/XOR/TEST (Intel SDM: AF undefined).

order_value_gate_115.Machine tracks CF/ZF/SF/OF/PF in a flags list but
no AF, and re009_state_export_nil_struct_115.BodyMachine inherits an
evaluator that tracks ZF/SF/CF/OF/PF but no AF, so a stale/uninitialised
AF would survive a logic/test instruction in both.  Add/adc must define
the bit-3 carry and sub/cmp/sbb the bit-3 borrow, including carry-in.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_value_gate_115 as gate  # noqa: E402
import re009_state_export_nil_struct_115 as re009  # noqa: E402


class OrderValueGateAfTest(unittest.TestCase):
    def machine(self):
        return gate.Machine(None, 0, 1)

    def test_af_initialised_and_poisoned_by_logic_and_test(self):
        m = self.machine()
        self.assertIs(m.af, False)
        m.set_flags(0x0F, 0x01, 0x10, 8, False)   # add: bit-3 carry
        self.assertIs(m.af, True)
        m.logic("xor", gate.const(0xFF), gate.const(0xFF), 8)
        self.assertIsNone(m.af)
        self.assertTrue(m.flags[1])               # ZF
        self.assertFalse(m.flags[0])              # CF cleared
        m.set_flags(0x10, 0x01, 0x0F, 8, True)    # sub: bit-3 borrow
        self.assertIs(m.af, True)
        m.test(gate.const(0xF0), gate.const(0x0F), 8)
        self.assertIsNone(m.af)
        self.assertTrue(m.flags[1])

    def test_add_sub_define_af(self):
        m = self.machine()
        m.set_flags(0x01, 0x01, 0x02, 8, False)
        self.assertIs(m.af, False)
        m.set_flags(0x11, 0x01, 0x10, 8, True)
        self.assertIs(m.af, False)
        m.logic("and", gate.const(0x0F), gate.const(0xF0), 8)
        self.assertIsNone(m.af)
        m.logic("or", gate.const(0x01), gate.const(0x02), 8)
        self.assertIsNone(m.af)


class Re009AfTest(unittest.TestCase):
    def machine(self):
        return re009.BodyMachine(None)

    def test_af_initialised_and_poisoned_by_logic(self):
        m = self.machine()
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 0x01, 8)
        self.assertIs(m.af, True)
        m.flags_logic(0, 8)                   # and/or/xor/test result
        self.assertIsNone(m.af)
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)

    def test_add_sub_define_af(self):
        m = self.machine()
        m.flags_add(0x01, 0x01, 8)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 0x01, 8)            # bit-3 borrow
        self.assertIs(m.af, True)
        m.flags_sub(0x11, 0x01, 8)
        self.assertIs(m.af, False)

    def test_adc_sbb_carry_in_and_undefined_cf(self):
        m = self.machine()
        m.cf = True
        m.flags_adc(0x0F, 0x00, 8)            # carry-in makes bit-3 carry
        self.assertIs(m.af, True)
        m.cf = True
        m.flags_sbb(0x10, 0x0F, 8)            # borrow incl. carry-in
        self.assertIs(m.af, True)
        m.cf = None
        with self.assertRaises(re009.ToolError):
            m.flags_adc(0, 0, 8)
        self.assertIsNone(m.af)
        m.cf = None
        with self.assertRaises(re009.ToolError):
            m.flags_sbb(0, 0, 8)
        self.assertIsNone(m.af)


if __name__ == "__main__":
    unittest.main()
