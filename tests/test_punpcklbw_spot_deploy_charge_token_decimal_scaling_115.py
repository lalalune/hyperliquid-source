#!/usr/bin/env python3
"""PUNPCKLBW (66 0F 60) in the spot-deploy-charge/token-decimal-scaling #115 emulators.

The spot-deploy charge interpreter (node #115 impl_spot_deploy.rs bodies
0x2c57090, 0x55cbcc0, 0x55cc610) and the token-decimals scaling
interpreter (node #115 l1/src/spot_meta.rs helpers 0x434f660, 0x434f790,
0x434f910) both refused 66 0F 60: their two_byte overrides modelled the
sibling packed forms (pand 66 0F DB, paddw 66 0F FD and pcmpeqd
66 0F 76 in both, por 66 0F EB and pxor 66 0F EF in token-decimal) but
not punpcklbw, and the shared evaluator falls through to "not modelled".
PUNPCKLBW interleaves the low eight bytes of the 128-bit destination
with the low eight bytes of the xmm/m128 source (destination byte i at
2i, source byte i at 2i+1); a legacy SSE m128 operand must be 16-byte
aligned, an unknown operand keeps the result unknown, and EFLAGS are
untouched.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import spot_deploy_charge_115 as spot  # noqa: E402
import token_decimal_scaling_115 as token  # noqa: E402

TOOLS = (spot, token)
ENTRY = 0x1000
DEST = bytes(range(16))
SRC = bytes(range(0xA0, 0xB0))
EXPECT = bytes([0x00, 0xA0, 0x01, 0xA1, 0x02, 0xA2, 0x03, 0xA3,
                0x04, 0xA4, 0x05, 0xA5, 0x06, 0xA6, 0x07, 0xA7])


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
    machine.flags = [True, False, True, False, True]
    if mem:
        machine.mem.update(mem)
    for reg, value in (regs or {}).items():
        machine.set_reg(reg, value)
    machine.two_byte(insn, insn.key, 16, (insn.rex & 4) << 1, ENTRY)
    return machine


class PunpcklbwTests(unittest.TestCase):
    def test_punpcklbw_register_source_interleaves_low_bytes(self):
        # 66 0f 60 c8: punpcklbw xmm1, xmm0; only the low eight
        # bytes of each operand participate.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [SRC, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0x60, 0xC8], xmm)
                self.assertEqual(machine.xmm[1], EXPECT)
                self.assertEqual(machine.xmm[0], SRC)
                self.assertEqual(machine.flags,
                                 [True, False, True, False, True])

    def test_punpcklbw_aligned_memory_source(self):
        # 66 0f 60 08: punpcklbw xmm1, [rax] with rax = 0x2000 (aligned)
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                mem = {0x2000 + i: b for i, b in enumerate(SRC)}
                xmm = [None, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0x60, 0x08], xmm,
                              mem=mem, regs={0: 0x2000})
                self.assertEqual(machine.xmm[1], EXPECT)

    def test_punpcklbw_rex_r_destination(self):
        # 66 44 0f 60 c8: punpcklbw xmm9, xmm0
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [SRC] + [None] * 8 + [DEST] + [None] * 6
                machine = run(tool, [0x66, 0x44, 0x0F, 0x60, 0xC8], xmm)
                self.assertEqual(machine.xmm[9], EXPECT)
                self.assertEqual(machine.xmm[0], SRC)

    def test_punpcklbw_unaligned_memory_refused(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [None, DEST] + [None] * 14
                with self.assertRaises(Exception):
                    run(tool, [0x66, 0x0F, 0x60, 0x08], xmm,
                        regs={0: 0x2001})

    def test_punpcklbw_unknown_operand_stays_unknown(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                xmm = [None, DEST] + [None] * 14
                machine = run(tool, [0x66, 0x0F, 0x60, 0xC8], xmm)
                self.assertIsNone(machine.xmm[1])

    def test_mmx_and_rep_forms_refused(self):
        # 0f 60 c8 is MMX punpcklbw (no 66h); f2/f3 66 0f 60 c8 is not it.
        for tool in TOOLS:
            for raw in ([0x0F, 0x60, 0xC8],
                        [0xF2, 0x66, 0x0F, 0x60, 0xC8],
                        [0xF3, 0x66, 0x0F, 0x60, 0xC8]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    xmm = [SRC, DEST] + [None] * 14
                    with self.assertRaises(Exception):
                        run(tool, raw, xmm)


if __name__ == "__main__":
    unittest.main()
