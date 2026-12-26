#!/usr/bin/env python3
"""AND 20/21/22/23 /r in the margin-mode #115 interpreters.

Both tools run concrete node #115 bodies through their own x86-64
interpreters (margin identifier deserializers 0x1fa4630, 0x3945390,
0x567f110, 0x1fac540, 0x394a4e0; margin-mode serializers 0x2924dc0,
0x3c41210, 0x5a27570 and name visitors 0x2868660 ff.) and both
already execute 'and' for the group-1 immediate and accumulator
forms, plus the sibling OR/XOR register forms 09/0b/31/33 -- but
neither decoded the AND register/memory forms 20/21/22/23, raising
"unsupported opcode 0x23" on main. AND clears CF and OF and sets
SF/ZF from the result at the operand width.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_margin_identifier_115 as ident  # noqa: E402
import re007_margin_mode_codec_115 as codec  # noqa: E402

TOOLS = (ident, codec)
ENTRY = 0x1000
SCRATCH = 0x1000_0000


def run(tool, code, regs=None, mem=None):
    data = bytes(code) + b"\xc3" + bytes(32)
    image = tool.Image.__new__(tool.Image)
    image.data = data
    image.secs = [{"address": ENTRY, "size": len(data), "offset": 0}]
    image.rela = {"offset": 0, "size": 0}
    image.cache = {}
    image.patches = {}
    mach = tool.Machine(image, {})
    for reg, value in (regs or {}).items():
        mach.regs[reg] = value
    for addr, value in (mem or {}).items():
        mach.store(addr, value, 8)
    mach.cf = mach.of = True
    mach.run(ENTRY)
    return mach


class AndRegRmTests(unittest.TestCase):
    def test_word_and_dword_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 23 c1: and eax, ecx (32-bit write zero-extends)
                m = run(tool, [0x23, 0xC1],
                        {0: 0xFFFF_FFFF_FF0F_0FF0, 1: 0x0FF0_F0F0})
                self.assertEqual(m.regs[0], 0x0F00_00F0)
                self.assertFalse(m.cf or m.of or m.zf or m.sf)
                # 21 c1: and ecx, eax
                m = run(tool, [0x21, 0xC1], {0: 0xFF0F, 1: 0xFFFF_0FF0})
                self.assertEqual(m.regs[1], 0x0F00)
                # 66 23 c1: and ax, cx (upper bits preserved)
                m = run(tool, [0x66, 0x23, 0xC1],
                        {0: 0x1234_5678_9ABC_FF0F, 1: 0x0FF0})
                self.assertEqual(m.regs[0], 0x1234_5678_9ABC_0F00)
                # 48 23 c1: and rax, rcx, sign result sets SF
                m = run(tool, [0x48, 0x23, 0xC1],
                        {0: 0x8000_0000_0000_00FF, 1: 0xFFFF_FFFF_FFFF_FF0F})
                self.assertEqual(m.regs[0], 0x8000_0000_0000_000F)
                self.assertTrue(m.sf)
                self.assertFalse(m.cf or m.of or m.zf)

    def test_byte_forms_and_zero_flag(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 22 c1: and al, cl (upper bits preserved)
                m = run(tool, [0x22, 0xC1], {0: 0x1234_00F0, 1: 0x0F})
                self.assertEqual(m.regs[0], 0x1234_0000)
                self.assertTrue(m.zf)
                self.assertFalse(m.cf or m.of or m.sf)
                # 20 c8: and al, cl
                m = run(tool, [0x20, 0xC8], {0: 0xFF, 1: 0x81})
                self.assertEqual(m.regs[0], 0x81)
                self.assertTrue(m.sf)

    def test_memory_and_rex_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 23 01: and eax, [rcx]
                m = run(tool, [0x23, 0x01], {0: 0xFF0F, 1: SCRATCH},
                        {SCRATCH: 0x0FF0})
                self.assertEqual(m.regs[0], 0x0F00)
                # 21 01: and [rcx], eax
                m = run(tool, [0x21, 0x01], {0: 0xFF0F, 1: SCRATCH},
                        {SCRATCH: 0xFFFF_0FF0})
                self.assertEqual(m.load(SCRATCH, 4), 0x0F00)
                # 4c 23 c1: and r8, rcx ; 49 23 c1: and rax, r9
                m = run(tool, [0x4C, 0x23, 0xC1], {8: 0xFF0F, 1: 0x0FF0})
                self.assertEqual(m.regs[8], 0x0F00)
                m = run(tool, [0x49, 0x23, 0xC1], {0: 0xFF0F, 9: 0x0FF0})
                self.assertEqual(m.regs[0], 0x0F00)

    def test_refused_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 22 e8: and ch, al -- legacy high byte refused,
                # but 40 22 e8 is and bpl, al and runs.
                with self.assertRaises(tool.Reject):
                    run(tool, [0x22, 0xE8], {0: 0x0F, 5: 0xFF})
                m = run(tool, [0x40, 0x22, 0xE8], {0: 0x0F, 5: 0xFF})
                self.assertEqual(m.regs[5] & 0xFF, 0x0F)
                # f3 23 c1: rep prefix refused
                with self.assertRaises(tool.Reject):
                    run(tool, [0xF3, 0x23, 0xC1], {0: 1, 1: 1})


if __name__ == "__main__":
    unittest.main()
