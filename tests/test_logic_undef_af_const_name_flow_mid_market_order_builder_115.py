#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in const-name-flow / mid-market-order-builder (#115).

Logic ops occur in the pinned bodies of both tools
(const_name_flow_115 MISSING 0x1773fd0: 48 85 f6 test rsi,rsi at
0x1774001 and 31 d2 xor edx,edx at 0x1774009;
mid_market_order_builder_115 BUILDERS 0x23e3b40: 48 85 c9 test rcx,rcx
at 0x23e3be3, 48 21 ca and rdx,rcx at 0x23e3bf6 and 48 31 c8
xor rax,rcx at 0x23e3bf9).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Both interpreters' set_logic never touched AF (AF was
not even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of being poisoned as undefined. The same
stale-flag bug applied to mul/imul (SF/ZF/PF/AF undefined) and
div/idiv (all status flags undefined).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import const_name_flow_115 as const  # noqa: E402
import mid_market_order_builder_115 as mid  # noqa: E402

MODULES = (const, mid)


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

    def test_mul_div_poison_undefined_flags_both(self):
        for mod in MODULES:
            # mul: CF/OF defined, SF/ZF/PF/AF undefined.
            m = mod.Machine(None)
            m.regs[0] = 3  # RAX
            m.regs[1] = 4
            m.sf = m.zf = m.pf = m.af = True
            m.step(mod.Insn(0x1000, 2, "mul", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 12, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            # div: all status flags undefined.
            m = mod.Machine(None)
            m.regs[0] = 13  # RAX
            m.regs[2] = 0  # RDX
            m.regs[1] = 4
            m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
            m.step(mod.Insn(0x1000, 2, "div", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 3, mod.__name__)
            self.assertEqual(m.regs[2], 1, mod.__name__)
            for flag in ("cf", "of", "sf", "zf", "pf", "af"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_condition_refuses_poisoned_flags_both(self):
        for mod in MODULES:
            # mul poisons SF/ZF/PF/AF: JE/JNE/JS/JP must refuse, while
            # JB/JAE read the defined CF and still resolve.
            m = mod.Machine(None)
            m.regs[0] = 3
            m.regs[1] = 4
            m.step(mod.Insn(0x1000, 2, "mul", ("r", 1), None, 8))
            for code in (4, 5, 8, 9, 10, 11):  # je jne js jns jp jnp
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF=0
            self.assertTrue(m.condition(3), mod.__name__)  # jae: CF=0
            # div poisons every status flag: even JO refuses.
            m = mod.Machine(None)
            m.regs[0] = 13
            m.regs[2] = 0
            m.regs[1] = 4
            m.step(mod.Insn(0x1000, 2, "div", ("r", 1), None, 8))
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0)  # jo
            # A defined flag that already decides a compound condition
            # still resolves despite a poisoned sibling flag.
            m = mod.Machine(None)
            m.cf, m.zf = True, None
            self.assertTrue(m.condition(6), mod.__name__)  # jbe via CF
            m.zf, m.sf, m.of = True, None, False
            self.assertTrue(m.condition(14), mod.__name__)  # jle via ZF


if __name__ == "__main__":
    unittest.main()
