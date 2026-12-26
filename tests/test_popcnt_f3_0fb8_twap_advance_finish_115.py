#!/usr/bin/env python3
"""POPCNT F3 0F B8 in the node #115 TWAP advance/finish emulators.

twap_advance_115 and twap_finish_115 already decode the neighbouring
F3 0F BC (TZCNT) and F3 0F BD (LZCNT) forms, but F3 0F B8 /r
(POPCNT r16/r32/r64, r/m16/r/m32/r/m64) fell through to
"undecodable opcode".  POPCNT counts the set bits of the source at
the operand width, clears CF/OF/SF/AF/PF, and sets ZF exactly when
the source is zero.  Without F3 the encoding is JMPE/#UD and F2 is
not a valid mandatory prefix here, so those forms stay refused.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115 as advance_mod  # noqa: E402
import twap_finish_115 as finish_mod  # noqa: E402

ENTRY = 0x1000
MODULES = (advance_mod, finish_mod)
RAX, RCX = 0, 1


def decode(mod, raw):
    code = bytes(raw) + b"\x90" * 16
    return mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], ENTRY)


class PopcntTest(unittest.TestCase):
    def test_decode_widths(self):
        for mod in MODULES:
            row = decode(mod, [0xF3, 0x0F, 0xB8, 0xC1])
            self.assertEqual((row.op, row.a, row.b, row.width),
                             ("popcnt", ("r", RAX), ("r", RCX), 4))
            row = decode(mod, [0xF3, 0x48, 0x0F, 0xB8, 0xC1])
            self.assertEqual((row.op, row.width), ("popcnt", 8))
            row = decode(mod, [0x66, 0xF3, 0x0F, 0xB8, 0xC1])
            self.assertEqual((row.op, row.width), ("popcnt", 2))

    def test_step_counts_and_clears_flags(self):
        for mod in MODULES:
            machine = mod.Machine(object())
            machine.regs[RAX] = (1 << 64) - 1
            machine.regs[RCX] = 0x80000000F0F0F0F0
            machine.cf = machine.of = machine.sf = machine.pf = True
            machine.af = True
            machine.zf = True
            machine.step(decode(mod, [0xF3, 0x48, 0x0F, 0xB8, 0xC1]))
            self.assertEqual(machine.regs[RAX], 17)
            self.assertFalse(machine.cf or machine.of or machine.sf
                             or machine.pf or machine.af or machine.zf)

    def test_step_zero_sets_zf_and_32bit_zero_extends(self):
        for mod in MODULES:
            machine = mod.Machine(object())
            machine.regs[RAX] = (1 << 64) - 1
            machine.regs[RCX] = 1 << 40  # above the 32-bit source width
            machine.step(decode(mod, [0xF3, 0x0F, 0xB8, 0xC1]))
            self.assertEqual(machine.regs[RAX], 0)
            self.assertTrue(machine.zf)

    def test_step_16bit_preserves_upper_and_counts_low_word(self):
        for mod in MODULES:
            machine = mod.Machine(object())
            machine.regs[RAX] = 0xDEADBEEF00000000
            machine.regs[RCX] = 0xFFFF00000000FFFF
            machine.step(decode(mod, [0x66, 0xF3, 0x0F, 0xB8, 0xC1]))
            self.assertEqual(machine.regs[RAX], 0xDEADBEEF00000010)
            self.assertFalse(machine.zf)

    def test_step_memory_source(self):
        for mod in MODULES:
            machine = mod.Machine(object())
            machine.memory.write(mod.HEAP_BASE, 4, 0x0F0F0F0F)
            machine.regs[RAX] = mod.HEAP_BASE
            machine.step(decode(mod, [0xF3, 0x0F, 0xB8, 0x00]))
            self.assertEqual(machine.regs[RAX], 16)

    def test_unprefixed_and_f2_forms_refused(self):
        for mod in MODULES:
            for raw in ([0x0F, 0xB8, 0xC1], [0xF2, 0x0F, 0xB8, 0xC1],
                        [0x66, 0x0F, 0xB8, 0xC1]):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, raw)


if __name__ == "__main__":
    unittest.main()
