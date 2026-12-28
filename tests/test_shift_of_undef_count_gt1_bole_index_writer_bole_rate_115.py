#!/usr/bin/env python3
"""Shift/rotate OF undefined for count > 1 in bole-index-writer / bole-rate (#115).

Multi-bit shifts occur in the named bodies of both tools
(bole_index_writer_115 body 0x36a0200: c1 ff 0d sar edi,0xd at
0x36a04c9, 48 c1 ef 27 shr rdi,0x27 at 0x36a04e9;
bole_rate115 body 0x36a08b0: c1 ea 10 shr edx,0x10 at 0x36a09cb,
48 c1 e8 21 shr rax,0x21 at 0x36a0cf4).
For SHL/SHR/SAR and ROL/ROR/RCL/RCR, OF is defined only when the
masked count is 1; for a count greater than 1 OF is undefined
(Intel SDM). Both interpreters forced OF to False after a multi-bit
shift via set_logic and left OF stale after a multi-bit rotate, so a
later jo/jl/setcc/cmov silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bole_index_writer_115 as writer  # noqa: E402
import bole_rate115 as rate  # noqa: E402

MODULES = (writer, rate)


def run(mod, hexbytes, rax=0x10, rdx=0x10):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RDX] = rdx
    machine.of = True  # stale/invented value must not survive
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of_both(self):
        for mod in MODULES:
            # shl rax,4 / shr edx,0x10 / sar rax,0x3f / shr rax,0x21
            for code in ("48c1e004", "c1ea10", "48c1f83f", "48c1e821"):
                m = run(mod, code)
                self.assertIsNone(m.of, (mod.__name__, code))
            m = run(mod, "48c1e004")
            self.assertEqual(m.regs[mod.RAX], 0x100, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)

    def test_multi_bit_rotate_poisons_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1c003")  # rol rax,3
            self.assertIsNone(m.of, mod.__name__)
            self.assertEqual(m.regs[mod.RAX], 0x80, mod.__name__)

    def test_condition_on_undefined_of_halts_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e004")  # shl rax,4
            for code in (0, 1, 12, 13, 14, 15):  # jo/jno/jl/jge/jle/jg
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: no OF
            self.assertFalse(m.condition(4), mod.__name__)  # je: no OF

    def test_count_one_and_zero_of_unchanged_both(self):
        for mod in MODULES:
            m = run(mod, "48d1e0", rax=1 << 62)  # shl rax,1
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(0), mod.__name__)  # jo
            m = run(mod, "48c1e000")  # shl rax,0: flags unchanged
            self.assertIs(m.of, True, mod.__name__)
            m = run(mod, "48c1e004")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax restores a defined OF
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)


if __name__ == "__main__":
    unittest.main()
