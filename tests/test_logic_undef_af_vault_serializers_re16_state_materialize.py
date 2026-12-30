#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in vault serializers + re16 materialize (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): vault packed writer 0x44a6a20..0x44a6ead has xor-imm
4080f501 @0x44a6a3f and or-imm 4080cd8d @0x44a6a47; tagged writer
0x44a66f0..0x44a6a20, prefix writers 0x44f9110..0x44f9173 /
0x44f9180..0x44f91dc and materializer 0x3c2e860..0x3c2f45b have no
and/or/xor/test hits (their evaluators still route logic/shift flag
updates through the same helpers). No CVTDQ2PD (f30fe6/660fe6) in any
of these bodies. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF
are set from the result and AF is architecturally undefined (Intel
SDM). Neither Machine tracked AF at all, so AF was missing/stale as if
defined. add/sub/cmp/adc/sbb define AF as the bit-3 carry/borrow,
including carry-in; an undefined (None) CF poisons AF and adc/sbb
with undefined CF are refused.
"""
import inspect
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re16_state_materialize115 as mat  # noqa: E402
import vault_serializers_115 as vault  # noqa: E402


def vault_machine():
    m = vault.JumpMachine.__new__(vault.JumpMachine)
    m.af = False
    return m


def mat_machine():
    m = mat.Machine.__new__(mat.Machine)
    m.af = False
    m.cf = False
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIn("self.af = False", inspect.getsource(vault.JumpMachine.__init__))
        self.assertIn("self.af = False", inspect.getsource(mat.Machine.reset))

    def test_logic_poisons_af(self):
        m = vault_machine()
        m.add_sub(0x0F, 1, 0, 4, False)
        self.assertIs(m.af, True)
        m.set_logic(0, 4)
        self.assertIsNone(m.af)
        n = mat_machine()
        n.flags_add(0x0F, 1, 32)
        self.assertIs(n.af, True)
        n.flags_logic(0, 32)
        self.assertIsNone(n.af)

    def test_add_sub_define_af(self):
        m = vault_machine()
        m.add_sub(0x0F, 1, 0, 4, False)
        self.assertIs(m.af, True)
        m.add_sub(0x10, 1, 0, 4, True)
        self.assertIs(m.af, True)
        m.add_sub(0x11, 1, 0, 4, True)
        self.assertIs(m.af, False)
        n = mat_machine()
        n.flags_sub(0x10, 1, 32)
        self.assertIs(n.af, True)
        n.flags_sub(0x11, 1, 32)
        self.assertIs(n.af, False)

    def test_adc_sbb_carry_in_defines_af(self):
        m = vault_machine()
        m.add_sub(0x0E, 1, 1, 4, False)  # adc with carry-in
        self.assertIs(m.af, True)
        m.add_sub(0x10, 0, 1, 4, True)  # sbb with borrow-in
        self.assertIs(m.af, True)
        n = mat_machine()
        n.cf = True
        n.flags_adc(0x0E, 1, 32)
        self.assertIs(n.af, True)
        n.cf = True
        n.flags_sbb(0x10, 0, 32)
        self.assertIs(n.af, True)

    def test_undefined_cf_poisons_af_and_refuses_adc_sbb(self):
        n = mat_machine()
        n.cf = None
        with self.assertRaises(Exception):
            n.flags_adc(1, 1, 32)
        self.assertIsNone(n.af)
        n.af = True
        n.cf = None
        with self.assertRaises(Exception):
            n.flags_sbb(1, 1, 32)
        self.assertIsNone(n.af)


if __name__ == "__main__":
    unittest.main()
