#!/usr/bin/env python3
"""NEG defined AF in action-timed-router / action-wire-nonce-admission (#115).

NEG occurs in the pinned bodies of both tools
(action_timed_router_115 RECORD_FN 0x5c84210: 48 f7 da neg rdx at
0x5c84253; action_wire_nonce_admission_115 TABLE_DROP 0x3ddd030:
48 f7 da neg rdx at 0x3ddd067). NEG defines CF, OF, SF, ZF and PF;
AF is defined as the borrow out of bit 3 for 0 - operand
(set unless the operand low nibble is zero). Both interpreters
routed NEG through add_sub, which never set AF at all (AF was not
even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of the defined borrow.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_timed_router_115 as router  # noqa: E402
import action_wire_nonce_admission_115 as admission  # noqa: E402

MODULES = (router, admission)
RDX = 2


def run_neg(mod, value):
    machine = mod.Machine(None)
    machine.regs[RDX] = value
    machine.af = True  # stale defined value from a previous instruction
    machine.step(mod.Insn(0x1000, 3, "neg", ("r", RDX), None, 8))
    return machine


class NegUndefAf(unittest.TestCase):
    def test_defined_flags_and_af_both(self):
        for mod in MODULES:
            m = run_neg(mod, 0x10)
            self.assertEqual(m.regs[RDX], (1 << 64) - 0x10, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.of, mod.__name__)
            self.assertTrue(m.sf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            self.assertTrue(m.pf, mod.__name__)  # low byte 0xF0: even parity
            self.assertIs(m.af, False, mod.__name__)
            m = run_neg(mod, 0)
            self.assertEqual(m.regs[RDX], 0, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)
            self.assertIs(m.af, False, mod.__name__)
            m = run_neg(mod, 1 << 63)
            self.assertTrue(m.of, mod.__name__)
            self.assertIs(m.af, False, mod.__name__)

    def test_neg_low_nibble_borrows_af_both(self):
        for mod in MODULES:
            self.assertIs(run_neg(mod, 0x01).af, True, mod.__name__)
            self.assertIs(run_neg(mod, 0x1F).af, True, mod.__name__)
            self.assertIs(run_neg(mod, 0x10).af, False, mod.__name__)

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
