#!/usr/bin/env python3
"""NEG defined AF in funding-premium / vault-amount-helper (#115).

NEG occurs in the pinned bodies of both tools
(funding_premium115 IMPACT 0x46a6370: 48 f7 df neg rdi at
0x46a64f9; vault_amount_helper115 EXTRA 0x3694920: 48 f7 d8 neg rax at
0x3694943). NEG is 0-operand: OF, SF, ZF, AF and PF are set
according to the result (Intel SDM), so AF is defined. Both
interpreters routed NEG through add_sub, which never set AF at all
(AF was not even initialised), so AF silently kept whatever a
previous handler left -- or raised AttributeError -- instead of the
defined borrow-out-of-bit-3 value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115 as premium  # noqa: E402
import vault_amount_helper115 as vault  # noqa: E402

MODULES = (premium, vault)
RAX = 0


def run_neg(mod, value):
    machine = mod.Machine(None)
    machine.regs[RAX] = value
    machine.af = True  # stale defined value from a previous instruction
    machine.step(mod.Insn(0x1000, 3, "neg", ("r", RAX), None, 8))
    return machine


class NegDefinedAf(unittest.TestCase):
    def test_defined_flags_and_af_both(self):
        for mod in MODULES:
            m = run_neg(mod, 0x10)
            self.assertEqual(m.regs[RAX], (1 << 64) - 0x10, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.of, mod.__name__)
            self.assertTrue(m.sf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            self.assertTrue(m.pf, mod.__name__)  # low byte 0xF0: even parity
            self.assertIs(m.af, False, mod.__name__)  # 0x0-0x0: no nibble borrow
            m = run_neg(mod, 0)
            self.assertEqual(m.regs[RAX], 0, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)
            self.assertIs(m.af, False, mod.__name__)
            m = run_neg(mod, 1 << 63)
            self.assertTrue(m.of, mod.__name__)
            self.assertIs(m.af, False, mod.__name__)
            # 8-bit neg 0x05 -> 0xFB borrows out of the low nibble: AF=1;
            # neg 0x10 -> 0xF0 does not: AF=0.
            for value, expected_af in ((0x05, True), (0x10, False)):
                m = mod.Machine(None)
                m.regs[RAX] = value
                m.af = None
                m.step(mod.Insn(0x1000, 3, "neg", ("r", RAX), None, 1))
                self.assertIs(m.af, expected_af, (mod.__name__, hex(value)))

    def test_af_initialised_both(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_later_cmp_restores_defined_af_both(self):
        for mod in MODULES:
            m = run_neg(mod, 0x10)
            m.regs[0] = 0x1F
            m.step(mod.Insn(0x1003, 3, "cmp", ("r", 0), ("r", 0), 8))
            self.assertIs(m.af, False, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)

    def test_add_sub_defines_af_both(self):
        for mod in MODULES:
            m = run_neg(mod, 0x10)
            m.regs[0] = 0x0F
            m.regs[1] = 0x01
            m.step(mod.Insn(0x1003, 3, "add", ("r", 0), ("r", 1), 8))
            self.assertEqual(m.regs[0], 0x10, mod.__name__)
            self.assertIs(m.af, True, mod.__name__)  # carry out of bit 3


if __name__ == "__main__":
    unittest.main()
