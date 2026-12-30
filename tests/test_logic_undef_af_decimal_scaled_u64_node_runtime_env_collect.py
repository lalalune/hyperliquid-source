#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in decimal-scaled-u64 + env-collect (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): node_runtime_env_collect argv fn 0x5c9a530..0x5c9a710
has 15 and/or/xor/test hits (test 4885c0 @0x5c9a54c, xor 31ff
@0x5c9a573) and env fn 0x5c9a710..0x5c9ab00 has 23 (test 4d85ed
@0x5c9a775, and-imm 4883e2f8 @0x5c9a834, or 4909f9 @0x5c9a86b).
No CVTDQ2PD (f30fe6/660fe6) in either window. For AND/OR/XOR/TEST,
OF and CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Neither evaluator tracked AF
at all (decimal_scaled_u64 flags had no AF slot; env-collect Cpu had
no af), so AF was missing/stale as if defined. add/adc/sub/sbb/cmp
define AF as the bit-3 carry/borrow, including carry-in.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_scaled_u64 as dec  # noqa: E402
import node_runtime_env_collect as env  # noqa: E402


class LogicUndefAfTest(unittest.TestCase):
    def test_decimal_logic_poisons_af(self):
        m = dec.Machine(None)
        m.alu(0, 0x0f, 0x01, 32)  # add: bit-3 carry -> AF=1
        self.assertIs(m.flags[5], True)
        for kind in (1, 4, 6):  # or/and/xor
            m.alu(0, 0x0f, 0x01, 32)
            m.alu(kind, 0xf0, 0x0f, 32)
            self.assertIsNone(m.flags[5], kind)
        m.logic_flags(0x10, 32)  # test path
        self.assertIsNone(m.flags[5])

    def test_decimal_arith_defines_af(self):
        m = dec.Machine(None)
        m.alu(0, 0x08, 0x08, 32)
        self.assertIs(m.flags[5], True)
        m.alu(0, 0x01, 0x01, 32)
        self.assertIs(m.flags[5], False)
        m.alu(5, 0x10, 0x01, 32)  # sub: bit-3 borrow
        self.assertIs(m.flags[5], True)
        m.alu(7, 0x11, 0x01, 32)  # cmp: no borrow
        self.assertIs(m.flags[5], False)

    def test_decimal_adc_sbb_carry_in_af(self):
        m = dec.Machine(None)
        m.flags[0] = True  # CF in
        m.alu(2, 0x0f, 0x00, 32)  # adc: 0xf+0+1 crosses bit 3
        self.assertIs(m.flags[5], True)
        m.flags[0] = True
        m.alu(3, 0x10, 0x00, 32)  # sbb: 0x10-0-1 borrows bit 3
        self.assertIs(m.flags[5], True)

    def test_env_logic_poisons_af(self):
        cpu = env.Cpu(None)
        self.assertIs(cpu.af, False)
        env.flags_arith(cpu, 'add', 0x0f, 0x01, 32)
        self.assertIs(cpu.af, True)
        for kind in ('or', 'and', 'xor'):
            env.flags_arith(cpu, 'add', 0x0f, 0x01, 32)
            env.flags_arith(cpu, kind, 0xf0, 0x0f, 32)
            self.assertIsNone(cpu.af, kind)

    def test_env_arith_defines_af(self):
        cpu = env.Cpu(None)
        env.flags_arith(cpu, 'add', 0x08, 0x08, 32)
        self.assertIs(cpu.af, True)
        env.flags_arith(cpu, 'add', 0x01, 0x01, 32)
        self.assertIs(cpu.af, False)
        env.flags_arith(cpu, 'sub', 0x10, 0x01, 32)
        self.assertIs(cpu.af, True)
        env.flags_arith(cpu, 'cmp', 0x11, 0x01, 32)
        self.assertIs(cpu.af, False)


if __name__ == "__main__":
    unittest.main()
