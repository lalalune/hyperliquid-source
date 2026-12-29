#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in action-timed-router / action-wire-nonce-admission (#115).

Logic ops occur in the pinned bodies of both tools
(action_timed_router_115 ROUTER 0x55f99b0: 84 d2 test dl,dl at
0x55f99cd and 31 d2 xor edx,edx at 0x55fa752;
action_wire_nonce_admission_115 LOOKUP 0x3be7e80: 48 85 c0
test rax,rax at 0x3be7ef3, TABLE_DROP 0x3ddd030: 48 21 f2
and rdx,rsi at 0x3ddd06a and 31 d2 xor edx,edx at 0x3ddd086).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Both interpreters' set_logic never touched AF (AF was
not even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of being poisoned as undefined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_timed_router_115 as fold  # noqa: E402
import action_wire_nonce_admission_115 as gate  # noqa: E402

MODULES = (fold, gate)


def run_op(mod, op, left, right):
    machine = mod.Machine(None)
    machine.regs[0] = left
    machine.regs[1] = right
    machine.af = True  # stale defined value from a previous instruction
    machine.cf = machine.of = True
    machine.step(mod.Insn(0x1000, 2, op, ("r", 0), ("r", 1), 8))
    return machine


class LogicUndefAf(unittest.TestCase):
    def test_logic_ops_poison_af_both(self):
        cases = [
            ("xor", 0xFF, 0xFF, 0),
            ("and", 0xF0, 0x0F, 0),
            ("or", 0xF0, 0x0F, 0xFF),
            ("test", 0xF0, 0x0F, 0xF0),  # test does not write back
        ]
        for mod in MODULES:
            for op, left, right, expected in cases:
                m = run_op(mod, op, left, right)
                self.assertEqual(m.regs[0], expected, (mod.__name__, op))
                self.assertFalse(m.cf, (mod.__name__, op))
                self.assertFalse(m.of, (mod.__name__, op))
                self.assertIsNone(m.af, (mod.__name__, op))

    def test_defined_sf_zf_pf_both(self):
        for mod in MODULES:
            m = run_op(mod, "xor", 5, 5)
            self.assertTrue(m.zf, mod.__name__)
            self.assertFalse(m.sf, mod.__name__)
            self.assertTrue(m.pf, mod.__name__)  # 0: even parity
            m = run_op(mod, "or", 1 << 63, 0)
            self.assertTrue(m.sf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)

    def test_af_initialised_both(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_later_cmp_add_and_neg_restore_defined_af_both(self):
        for mod in MODULES:
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x1F
            m.step(mod.Insn(0x1003, 3, "cmp", ("r", 0), ("r", 0), 8))
            self.assertIs(m.af, False, mod.__name__)
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x0F
            m.regs[1] = 0x01
            m.step(mod.Insn(0x1003, 3, "add", ("r", 0), ("r", 1), 8))
            self.assertEqual(m.regs[0], 0x10, mod.__name__)
            self.assertIs(m.af, True, mod.__name__)  # carry out of bit 3
            # NEG AF is defined (borrow out of bit 3), not poisoned.
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x01
            m.step(mod.Insn(0x1003, 3, "neg", ("r", 0), None, 8))
            self.assertIs(m.af, True, mod.__name__)

    def test_mul_div_poison_af_pf_both(self):
        # AF/PF are also undefined after mul/imul/div (Intel SDM).
        for mod in MODULES:
            for op in ("mul", "imul1", "imul2"):
                m = mod.Machine(None)
                m.regs[0], m.regs[1] = 6, 7
                m.af = m.pf = True
                a = ("r", 1) if op != "imul2" else ("r", 0)
                m.step(mod.Insn(0x1000, 3, op, a, ("r", 1), 8))
                self.assertEqual(m.regs[0], 42, (mod.__name__, op))
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIsNone(m.pf, (mod.__name__, op))
            m = mod.Machine(None)
            m.regs[1] = 6
            m.af = m.pf = True
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 0), ("r", 1), 8, target=7))
            self.assertEqual(m.regs[0], 42, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            m = mod.Machine(None)
            m.regs[0], m.regs[1], m.regs[2] = 42, 7, 0
            m.af = m.pf = True
            m.step(mod.Insn(0x1000, 3, "div", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 6, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0xA)  # jp must not read poisoned PF as 0


if __name__ == "__main__":
    unittest.main()
