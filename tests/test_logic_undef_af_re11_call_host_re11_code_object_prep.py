"""AF must be poisoned after AND/OR/XOR/TEST (Intel SDM: AF undefined).

re11_call_host115.HostMachine and re11_code_object_prep115.Machine inherit
evaluators that track ZF/SF/CF/OF but no AF, so a stale/uninitialised
AF would survive a logic/test instruction in both.  Add/adc must define
the bit-3 carry and sub/cmp/sbb the bit-3 borrow, including carry-in.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_call_host115 as host  # noqa: E402
import re11_code_object_prep115 as prep  # noqa: E402


class AfMixin:
    def machine(self):
        raise NotImplementedError

    def test_af_initialised_and_poisoned_by_logic(self):
        m = self.machine()
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 0x01, 8)           # bit-3 carry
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
        with self.assertRaises(self.error):
            m.flags_adc(0, 0, 8)
        self.assertIsNone(m.af)
        m.cf = None
        with self.assertRaises(self.error):
            m.flags_sbb(0, 0, 8)
        self.assertIsNone(m.af)


class HostAfTest(AfMixin, unittest.TestCase):
    error = host.ToolError

    def machine(self):
        return host.HostMachine(None)


class PrepAfTest(AfMixin, unittest.TestCase):
    error = prep.ToolError

    def machine(self):
        return prep.Machine(None)


if __name__ == "__main__":
    unittest.main()
