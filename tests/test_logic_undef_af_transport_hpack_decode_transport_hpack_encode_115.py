#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in transport-hpack-decode / transport-hpack-encode (#115).

Logic ops occur in the pinned bodies of both tools
(transport_hpack_decode_115 decode_int 0x177b320: 44 21 da and edx,r11d at
0x177b357 and 31 c0 xor eax,eax at 0x177b38d;
transport_hpack_encode_115 huffman_encode 0x179d760: 48 85 f6 test rsi,rsi at
0x179d76e and 45 31 f6 xor r14d,r14d at 0x179d785).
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
import transport_hpack_decode_115 as advance  # noqa: E402
import transport_hpack_encode_115 as finish  # noqa: E402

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

    def test_mul_imul_poison_af_both(self):
        for mod in MODULES:
            m = mod.Machine(None)
            m.regs[0] = 3
            m.regs[1] = 4
            m.af = True
            m.step(mod.Insn(0x1000, 2, "mul", ("r", 1), None, 8))
            self.assertIsNone(m.af, mod.__name__)
            m = mod.Machine(None)
            m.regs[0] = 3
            m.regs[1] = 4
            m.af = True
            m.step(mod.Insn(0x1000, 2, "imul2", ("r", 0), ("r", 1), 8))
            self.assertIsNone(m.af, mod.__name__)

    def test_pushf_popf_af_both(self):
        for mod in MODULES:
            m = mod.Machine(None)
            m.regs[mod.RSP] = mod.STACK_TOP - 0x100
            m.af = True
            m.step(mod.Insn(0x1000, 1, "pushf", None, None, 8))
            self.assertTrue(m.memory.read(m.regs[mod.RSP], 8) & 0x10, mod.__name__)
            # Poisoned AF must halt, not materialise as AF=0.
            m.af = None
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(mod.Insn(0x1001, 1, "pushf", None, None, 8))
            # POPF loads the AF bit back, clearing the poison.
            m.memory.write(m.regs[mod.RSP], 8, 0x10 | 0x2 | 0x200)
            m.step(mod.Insn(0x1002, 1, "popf", None, None, 8))
            self.assertIs(m.af, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
