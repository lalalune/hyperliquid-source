#!/usr/bin/env python3
"""PAND (66 0F DB) in the spot-deploy-charge/token-decimal-scaling #115 emulators.

The spot-deploy charge interpreter (node #115 impl_spot_deploy.rs bodies
0x2c57090, 0x55cbcc0, 0x55cc610) and the token-decimals scaling
interpreter (node #115 l1/src/spot_meta.rs helpers 0x434f660, 0x434f790,
0x434f910) both refused 66 0F DB: their two_byte overrides modelled the
sibling packed forms (pcmpeqd 66 0F 76 in both, por 66 0F EB and pxor
66 0F EF in token-decimal) but not pand, and the shared evaluator falls
through to "not modelled".  PAND is a plain bitwise AND of the 128-bit
destination with an xmm/m128 source; a legacy SSE m128 operand must be
16-byte aligned and an unknown operand keeps the result unknown.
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
DEST = bytes(range(0xF0, 0x100))
SRC = bytes(range(0x0F, 0x100, 0x10))
EXPECT = bytes(a & b for a, b in zip(DEST, SRC))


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


class PandTests(unittest.TestCase):
    def test_pand_register_source(self):
        # 66 0f db c8: pand xmm1, xmm0
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [SRC, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0xDB, 0xC8], xmm)
                self.assertEqual(machine.xmm[1], EXPECT)
                self.assertEqual(machine.xmm[0], SRC)

    def test_pand_aligned_memory_source(self):
        # 66 0f db 08: pand xmm1, [rax] with rax = 0x2000 (aligned)
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                mem = {0x2000 + i: b for i, b in enumerate(SRC)}
                xmm = [None, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0xDB, 0x08], xmm,
                              mem=mem, regs={0: 0x2000})
                self.assertEqual(machine.xmm[1], EXPECT)

    def test_pand_unaligned_memory_refused(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [None, DEST] + [None] * 14
                with self.assertRaises(Exception):
                    run(tool, [0x66, 0x0F, 0xDB, 0x08], xmm,
                        regs={0: 0x2001})

    def test_pand_unknown_operand_stays_unknown(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [None, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0xDB, 0xC8], xmm)
                self.assertIsNone(machine.xmm[1])

    def test_mmx_and_rep_forms_refused(self):
        # 0f db c8 is MMX pand (no 66h); f3 66 0f db c8 is not pand.
        for tool in TOOLS:
            for raw in ([0x0F, 0xDB, 0xC8], [0xF3, 0x66, 0x0F, 0xDB, 0xC8]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    xmm = [SRC, DEST] + [None] * 14
                    with self.assertRaises(Exception):
                        run(tool, raw, xmm)


if __name__ == "__main__":
    unittest.main()
