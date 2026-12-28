#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in bole-index-writer / book-insert-ring (#115).

Logic ops occur in the pinned bodies of both tools
(bole_index_writer_115 ACCRUE 0x36a0200: 31 c9 xor ecx,ecx at 0x36a02a7
and 48 85 db test rbx,rbx at 0x36a02e4;
book_insert_ring_115 DERIVE 0x4dce580: 48 85 c0 test rax,rax at
0x4dce597 and 45 31 c9 xor r9d,r9d at 0x4dce5ce).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Both interpreters' set_logic never touched AF (AF was
not even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of being poisoned as undefined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bole_index_writer_115 as bole  # noqa: E402
import book_insert_ring_115 as book  # noqa: E402

MODULES = (bole, book)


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

    def test_neg_defines_af_both(self):
        # NEG is 0-operand: AF is defined, not undefined (Intel SDM:
        # OF, SF, ZF, AF, PF set according to the result). Logic ops
        # above still poison AF; NEG must keep add_sub's AF.
        for mod in MODULES:
            for value, expected_af in ((0x05, True), (0x10, False)):
                m = mod.Machine(None)
                m.regs[0] = value
                m.af = None  # poisoned by a prior logic op
                m.step(mod.Insn(0x1000, 3, "neg", ("r", 0), None, 1))
                self.assertIs(m.af, expected_af, (mod.__name__, hex(value)))

    def test_af_initialised_both(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_later_cmp_and_add_restore_defined_af_both(self):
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


if __name__ == "__main__":
    unittest.main()
