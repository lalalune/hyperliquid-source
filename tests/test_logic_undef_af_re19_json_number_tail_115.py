#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in re19-json-number-tail (#115).

Logic ops occur in the pinned bodies (ENTRY 0x3ef20f0: 45 31 c0
xor r8d,r8d at 0x3ef2131, 84 d2 test dl,dl at 0x3ef215a and
48 09 c8 or rax,rcx at 0x3ef21a2; EXPONENT 0x3ef2820: 31 ff
xor edi,edi at 0x3ef2864).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). The interpreter's set_logic never touched AF (AF was
not even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of being poisoned as undefined. The same
stale-flag bug applied to mul/imul (SF/ZF/PF/AF undefined) and
div (all status flags undefined).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re19_json_number_tail_115 as mod  # noqa: E402

BT_MODULES = (mod,)


def run_op(op, left, right):
    machine = mod.Machine(None)
    machine.regs[0] = left
    machine.regs[1] = right
    machine.af = True  # stale defined value from a previous instruction
    machine.cf = machine.of = True
    machine.step(mod.Insn(0x1000, 2, op, ("r", 0), ("r", 1), 8))
    return machine


class LogicUndefAf(unittest.TestCase):
    def test_logic_ops_poison_af(self):
        cases = [
            ("xor", 0xFF, 0xFF, 0),
            ("and", 0xF0, 0x0F, 0),
            ("or", 0xF0, 0x0F, 0xFF),
            ("test", 0xF0, 0x0F, 0xF0),  # test does not write back
        ]
        for op, left, right, expected in cases:
            m = run_op(op, left, right)
            self.assertEqual(m.regs[0], expected, op)
            self.assertFalse(m.cf, op)
            self.assertFalse(m.of, op)
            self.assertIsNone(m.af, op)

    def test_defined_sf_zf_pf(self):
        m = run_op("xor", 5, 5)
        self.assertTrue(m.zf)
        self.assertFalse(m.sf)
        self.assertTrue(m.pf)  # 0: even parity
        m = run_op("or", 1 << 63, 0)
        self.assertTrue(m.sf)
        self.assertFalse(m.zf)
        self.assertIsNone(m.af)

    def test_af_initialised(self):
        self.assertIs(mod.Machine(None).af, False)

    def test_later_cmp_add_and_neg_restore_defined_af(self):
        m = run_op("xor", 5, 5)
        m.regs[0] = 0x1F
        m.step(mod.Insn(0x1003, 3, "cmp", ("r", 0), ("r", 0), 8))
        self.assertIs(m.af, False)
        m = run_op("xor", 5, 5)
        m.regs[0] = 0x0F
        m.regs[1] = 0x01
        m.step(mod.Insn(0x1003, 3, "add", ("r", 0), ("r", 1), 8))
        self.assertEqual(m.regs[0], 0x10)
        self.assertIs(m.af, True)  # carry out of bit 3
        # NEG AF is defined (borrow out of bit 3), not poisoned.
        m = run_op("xor", 5, 5)
        m.regs[0] = 0x01
        m.step(mod.Insn(0x1003, 3, "neg", ("r", 0), None, 8))
        self.assertIs(m.af, True)

    def test_mul_div_poison_undefined_flags(self):
        # mul: CF/OF defined, SF/ZF/PF/AF undefined.
        m = mod.Machine(None)
        m.regs[0] = 3  # RAX
        m.regs[1] = 4
        m.sf = m.zf = m.pf = m.af = True
        m.step(mod.Insn(0x1000, 2, "mul", ("r", 1), None, 8))
        self.assertEqual(m.regs[0], 12)
        self.assertFalse(m.cf)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)
        self.assertIsNone(m.af)
        # div: all status flags undefined.
        m = mod.Machine(None)
        m.regs[0] = 13  # RAX
        m.regs[2] = 0  # RDX
        m.regs[1] = 4
        m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
        m.step(mod.Insn(0x1000, 2, "div", ("r", 1), None, 8))
        self.assertEqual(m.regs[0], 3)
        self.assertEqual(m.regs[2], 1)
        for flag in ("cf", "of", "sf", "zf", "pf", "af"):
            self.assertIsNone(getattr(m, flag), flag)

    def test_shld_shrd_poison_af(self):
        for op in ("shld", "shrd"):
            m = mod.Machine(None)
            m.regs[0] = 0x8000000000000000
            m.regs[1] = 1
            m.af = True  # defined by a preceding add/cmp
            m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("r", 1), 8, target=8))
            self.assertIsNone(m.af, op)
            # A zero count preserves flags architecturally.
            m.af = True
            m.step(mod.Insn(0x1004, 4, op, ("r", 0), ("r", 1), 8, target=0))
            self.assertIs(m.af, True, op)

    def test_pushf_popf_af_bit(self):
        m = mod.Machine(None)
        m.regs[4] = mod.STACK_TOP  # RSP
        m.add_sub(0xF, 1, 0, 8, False)
        self.assertIs(m.af, True)
        m.step(mod.Insn(0x1000, 1, "pushf", None, None, 8))
        image = m.memory.read(m.regs[4], 8)
        self.assertTrue(image & 0x10, hex(image))
        m.af = False
        m.step(mod.Insn(0x1001, 1, "popf", None, None, 8))
        self.assertIs(m.af, True)
        # A poisoned AF has no defined image bit: pushf refuses.
        m.af = None
        with self.assertRaises(mod.Halt):
            m.step(mod.Insn(0x1002, 1, "pushf", None, None, 8))

    def test_condition_refuses_poisoned_flags(self):
        m = mod.Machine(None)
        m.regs[0] = 13
        m.regs[2] = 0
        m.regs[1] = 4
        m.step(mod.Insn(0x1000, 2, "div", ("r", 1), None, 8))
        for code in range(16):
            with self.assertRaises(mod.Halt, msg=code):
                m.condition(code)
        # mul poisons SF/ZF/PF/AF but defines CF/OF.
        m = mod.Machine(None)
        m.regs[0] = 3
        m.regs[1] = 4
        m.step(mod.Insn(0x1000, 2, "mul", ("r", 1), None, 8))
        self.assertIs(m.condition(2), False)  # jb: CF=0
        self.assertIs(m.condition(0), False)  # jo: OF=0
        for code in (4, 8, 10, 12, 14):
            with self.assertRaises(mod.Halt, msg=code):
                m.condition(code)

    def test_bt_bts_bsr_lzcnt_poison_undefined_flags(self):
        for mod in BT_MODULES:
            # BT (reg + imm) and BTS define only CF.
            for op, b in (("btr", ("r", 1)), ("btsr", ("r", 1)), ("bt", ("i", 3))):
                m = mod.Machine(None)
                m.regs[0] = 0b1000
                m.regs[1] = 3
                m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
                m.step(mod.Insn(0x1000, 4, op, ("r", 0), b, 8))
                self.assertIs(m.cf, True, (mod.__name__, op))
                for flag in ("of", "sf", "pf", "af"):
                    self.assertIsNone(getattr(m, flag), (mod.__name__, op, flag))
            # BSR/BSF define only ZF; LZCNT/TZCNT define CF+ZF.
            for op, defined in (("bsr", ("zf",)), ("bsf", ("zf",)),
                                ("lzcnt", ("cf", "zf")), ("tzcnt", ("cf", "zf"))):
                m = mod.Machine(None)
                m.regs[1] = 0x10
                m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
                m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("r", 1), 8))
                for flag in ("cf", "of", "sf", "zf", "pf", "af"):
                    if flag not in defined:
                        self.assertIsNone(getattr(m, flag), (mod.__name__, op, flag))


if __name__ == "__main__":
    unittest.main()
