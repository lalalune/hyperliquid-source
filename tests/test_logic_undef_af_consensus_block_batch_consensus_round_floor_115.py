#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in consensus-block-batch / consensus-round-floor (#115).

Logic ops occur in the pinned bodies of both tools
(consensus_block_batch_115 batch 0x2705af0: 4d 85 f6 test r14,r14 at
0x2705c1a and 4d 85 ed test r13,r13 at 0x2705c50;
consensus_round_floor_115 floor 0x294acb0: 31 ed xor ebp,ebp at
0x294acf9 and 48 85 c0 test rax,rax at 0x294ad7f).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Both interpreters' set_logic never touched AF (AF was
not even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of being poisoned as undefined. AF stays
defined for add/sub/cmp/inc/dec/neg (low-nibble carry/borrow).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_block_batch_115 as advance  # noqa: E402
import consensus_round_floor_115 as finish  # noqa: E402

MODULES = (advance, finish)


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

    def test_later_cmp_add_neg_restore_defined_af_both(self):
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
            # NEG AF is defined (borrow out of bit 3), not undefined.
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x01
            m.step(mod.Insn(0x1003, 3, "neg", ("r", 0), None, 8))
            self.assertIs(m.af, True, mod.__name__)
            m.regs[0] = 0x10
            m.step(mod.Insn(0x1006, 3, "neg", ("r", 0), None, 8))
            self.assertIs(m.af, False, mod.__name__)


if __name__ == "__main__":
    unittest.main()
