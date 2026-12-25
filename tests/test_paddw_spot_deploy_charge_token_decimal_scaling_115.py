#!/usr/bin/env python3
"""PADDW (66 0F FD) in the spot-deploy-charge/token-decimal-scaling #115 emulators.

The spot-deploy charge interpreter (node #115 impl_spot_deploy.rs bodies
0x2c57090, 0x55cbcc0, 0x55cc610) and the token-decimals scaling
interpreter (node #115 l1/src/spot_meta.rs helpers 0x434f660, 0x434f790,
0x434f910) both refused 66 0F FD: their two_byte overrides modelled the
sibling packed forms (pand 66 0F DB and pcmpeqd 66 0F 76 in both, por
66 0F EB and pxor 66 0F EF in token-decimal) but not paddw, and the
shared evaluator falls through to "not modelled".  PADDW adds the eight
word lanes of the 128-bit destination and an xmm/m128 source with
wraparound; a legacy SSE m128 operand must be 16-byte aligned and an
unknown operand keeps the result unknown.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import spot_deploy_charge_115 as spot  # noqa: E402
import token_decimal_scaling_115 as token  # noqa: E402

TOOLS = (spot, token)
ENTRY = 0x1000
DEST = struct.pack("<8H", 0xFFF0, 0x0001, 0x8000, 0xFFFF,
                   0x1234, 0x0000, 0x7FFF, 0xABCD)
SRC = struct.pack("<8H", 0x0020, 0xFFFF, 0x8000, 0x0001,
                  0x1111, 0x0000, 0x0001, 0x5433)
EXPECT = struct.pack("<8H", *[(a + b) & 0xFFFF for a, b in
                              zip(struct.unpack("<8H", DEST),
                                  struct.unpack("<8H", SRC))])


class Image:
    def __init__(self, data):
        self.data = data

    def read_only(self, va):
        return None


def run(tool, raw, xmm, mem=None, regs=None):
    data = bytes(raw) + bytes(16)
    insn = tool.cpu.decode(data, 0, ENTRY)
    machine = tool.Machine(Image(data))
    machine.xmm = list(xmm)
    if mem:
        machine.mem.update(mem)
    for reg, value in (regs or {}).items():
        machine.set_reg(reg, value)
    machine.two_byte(insn, insn.key, 16, (insn.rex & 4) << 1, ENTRY)
    return machine


class PaddwTests(unittest.TestCase):
    def test_paddw_register_source_wraparound(self):
        # 66 0f fd c8: paddw xmm1, xmm0
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [SRC, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0xFD, 0xC8], xmm)
                self.assertEqual(machine.xmm[1], EXPECT)
                self.assertEqual(machine.xmm[0], SRC)

    def test_paddw_aligned_memory_source(self):
        # 66 0f fd 08: paddw xmm1, [rax] with rax = 0x2000 (aligned)
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                mem = {0x2000 + i: b for i, b in enumerate(SRC)}
                xmm = [None, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0xFD, 0x08], xmm,
                              mem=mem, regs={0: 0x2000})
                self.assertEqual(machine.xmm[1], EXPECT)

    def test_paddw_unaligned_memory_refused(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [None, DEST] + [None] * 14
                with self.assertRaises(Exception):
                    run(tool, [0x66, 0x0F, 0xFD, 0x08], xmm,
                        regs={0: 0x2001})

    def test_paddw_unknown_operand_stays_unknown(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [None, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0xFD, 0xC8], xmm)
                self.assertIsNone(machine.xmm[1])

    def test_mmx_and_rep_forms_refused(self):
        # 0f fd c8 is MMX paddw (no 66h); f3 66 0f fd c8 is not paddw.
        for tool in TOOLS:
            for raw in ([0x0F, 0xFD, 0xC8], [0xF3, 0x66, 0x0F, 0xFD, 0xC8]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    xmm = [SRC, DEST] + [None] * 14
                    with self.assertRaises(Exception):
                        run(tool, raw, xmm)


if __name__ == "__main__":
    unittest.main()
