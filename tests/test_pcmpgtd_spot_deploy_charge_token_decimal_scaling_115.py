#!/usr/bin/env python3
"""PCMPGTD (66 0F 66) in the spot-deploy-charge/token-decimal-scaling #115 emulators.

The spot-deploy charge interpreter (node #115 impl_spot_deploy.rs
bodies 0x2c57090, 0x55cbcc0, 0x55cc610) and the token-decimal
scaling interpreter (node #115 l1/src/spot_meta.rs helpers
0x434f660, 0x434f790, 0x434f910, plus the 128-bit divide
0x63efec0, 256-bit multiply 0x43be790 and 256-bit divide
0x144dde0) both refused 66 0F 66: each models the sibling
pcmpeqd (66 0F 76), pand (66 0F DB) and paddw (66 0F FD), but
neither two_byte path modelled pcmpgtd and the shared evaluator
falls through to "not modelled". PCMPGTD compares four signed
dword lanes (all-ones where dest > source, else zero); a legacy
SSE m128 operand must be 16-byte aligned and an unknown operand
keeps the result unknown. The MMX form (no 66h) and any F2/F3
prefix are not pcmpgtd and stay refused.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import spot_deploy_charge_115 as spot  # noqa: E402
import token_decimal_scaling_115 as token  # noqa: E402

ENTRY = 0x1000
DEST = struct.pack("<4i", 5, -1, -2**31, 0)
SRC = struct.pack("<4i", 4, -1, 2**31 - 1, -1)
EXPECT = struct.pack("<4I", 0xFFFFFFFF, 0, 0, 0xFFFFFFFF)


def machine(tool, raw, xmm, mem=None, regs=None):
    data = bytes(raw) + bytes(16)
    image = tool.cpu.Image.__new__(tool.cpu.Image)
    image.data = data
    image.cache = {}
    image.slots = {}
    insn = tool.cpu.decode(data, 0, ENTRY)
    m = tool.Machine(image)
    m.xmm = list(xmm)
    m.flags = [True, False, True, False, True]
    if mem:
        m.mem.update(mem)
    for reg, value in (regs or {}).items():
        m.set_reg(reg, value)
    m.two_byte(insn, insn.key, 32, (insn.rex & 4) << 1, ENTRY)
    return m


class PcmpgtdTests(unittest.TestCase):
    def test_register_source_signed_compare(self):
        # 66 0f 66 c8: pcmpgtd xmm1, xmm0
        for tool in (spot, token):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x0F, 0x66, 0xC8],
                            [SRC, DEST] + [None] * 14)
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[0], SRC)
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_self_compare_is_zero(self):
        for tool in (spot, token):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x0F, 0x66, 0xC9],
                            [None, DEST] + [None] * 14)
                self.assertEqual(m.xmm[1], bytes(16))

    def test_rex_r_destination(self):
        # 66 44 0f 66 c8: pcmpgtd xmm9, xmm0
        for tool in (spot, token):
            with self.subTest(tool=tool.__name__):
                xmm = [SRC] + [None] * 8 + [DEST] + [None] * 6
                m = machine(tool, [0x66, 0x44, 0x0F, 0x66, 0xC8], xmm)
                self.assertEqual(m.xmm[9], EXPECT)

    def test_aligned_memory_source(self):
        # 66 0f 66 08: pcmpgtd xmm1, [rax]
        mem = {0x2000 + i: b for i, b in enumerate(SRC)}
        for tool in (spot, token):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x0F, 0x66, 0x08],
                            [None, DEST] + [None] * 14,
                            mem=mem, regs={0: 0x2000})
                self.assertEqual(m.xmm[1], EXPECT)

    def test_unaligned_memory_refused(self):
        for tool in (spot, token):
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(Exception):
                    machine(tool, [0x66, 0x0F, 0x66, 0x08],
                            [None, DEST] + [None] * 14,
                            regs={0: 0x2001})

    def test_unknown_operand_stays_unknown(self):
        for tool in (spot, token):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x0F, 0x66, 0xC8],
                            [None, DEST] + [None] * 14)
                self.assertIsNone(m.xmm[1])
                m = machine(tool, [0x66, 0x0F, 0x66, 0xC8],
                            [SRC, None] + [None] * 14)
                self.assertIsNone(m.xmm[1])

    def test_non_66_forms_refused(self):
        # 0f 66 is the MMX form; f2/f3 66 0f 66 is #UD.
        for tool in (spot, token):
            for raw in ([0x0F, 0x66, 0xC8],
                        [0xF2, 0x66, 0x0F, 0x66, 0xC8],
                        [0xF3, 0x66, 0x0F, 0x66, 0xC8]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    with self.assertRaises(Exception):
                        machine(tool, raw, [SRC, DEST] + [None] * 14)


if __name__ == "__main__":
    unittest.main()
