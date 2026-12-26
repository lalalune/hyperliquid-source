#!/usr/bin/env python3
"""MULPS (0F 59) in the tracker-lookup/varint-size-state #115 emulators.

The hash signature tracker interpreter (node #115 abci bodies
0x2bafce0, 0x2baff80, 0x27605d0, 0x27604d0 in
l1/src/abci/hash_signature_tracker.rs) and the varint size-state
interpreter (node #115 size-counter sites 0x29360e0, 0x58220e0,
0x5822160, 0x5822850, 0x5822b90) both refused 0F 59: neither
two_byte path modelled mulps and the shared evaluator falls through
to "not modelled". MULPS multiplies four single-precision lanes;
a legacy SSE m128 operand must be 16-byte aligned and an unknown
operand keeps the result unknown. The 66/F2/F3 forms are
mulpd/mulsd/mulss, not mulps, and stay refused.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import tracker_lookup_watermark_115 as tracker  # noqa: E402
import varint_size_state_115 as varint  # noqa: E402

ENTRY = 0x1000
DEST = struct.pack("<4f", 1.5, -2.0, 0.0, float("inf"))
SRC = struct.pack("<4f", 4.0, 0.5, -3.0, 2.0)
EXPECT = struct.pack("<4f", 6.0, -1.0, -0.0, float("inf"))


def machine(tool, raw, xmm, mem=None, regs=None):
    data = bytes(raw) + bytes(16)
    image = tool.cpu.Image.__new__(tool.cpu.Image)
    image.data = data
    image.cache = {}
    image.slots = {}
    insn = tool.cpu.decode(data, 0, ENTRY)
    m = varint.Machine(image) if tool is varint else tracker.Machine(image, {}, {})
    m.xmm = list(xmm)
    if mem:
        m.mem.update(mem)
    for reg, value in (regs or {}).items():
        m.set_reg(reg, value)
    m.two_byte(insn, insn.key, 32, (insn.rex & 4) << 1, ENTRY)
    return m


class MulpsTests(unittest.TestCase):
    def test_register_source_multiplies_lanes(self):
        # 0f 59 c8: mulps xmm1, xmm0
        for tool in (tracker, varint):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x0F, 0x59, 0xC8], [SRC, DEST] + [None] * 14)
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[0], SRC)

    def test_overflow_rounds_to_infinity(self):
        big = struct.pack("<4f", 3.0e38, -3.0e38, 1.0, 2.0)
        two = struct.pack("<4f", 2.0, 2.0, 1.0, 1.0)
        expect = struct.pack("<4f", float("inf"), float("-inf"), 1.0, 2.0)
        for tool in (tracker, varint):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x0F, 0x59, 0xC8], [two, big] + [None] * 14)
                self.assertEqual(m.xmm[1], expect)

    def test_rex_r_destination(self):
        # 44 0f 59 c8: mulps xmm9, xmm0
        for tool in (tracker, varint):
            with self.subTest(tool=tool.__name__):
                xmm = [SRC] + [None] * 8 + [DEST] + [None] * 6
                m = machine(tool, [0x44, 0x0F, 0x59, 0xC8], xmm)
                self.assertEqual(m.xmm[9], EXPECT)

    def test_aligned_memory_source(self):
        # 0f 59 08: mulps xmm1, [rax]
        # varint's qualified fields hold no aligned m128 cell; tracker covers memory.
        mem = {0x2000 + i: b for i, b in enumerate(SRC)}
        m = machine(tracker, [0x0F, 0x59, 0x08], [None, DEST] + [None] * 14,
                    mem=mem, regs={0: 0x2000})
        self.assertEqual(m.xmm[1], EXPECT)

    def test_unaligned_memory_refused(self):
        for tool in (tracker, varint):
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(Exception):
                    machine(tool, [0x0F, 0x59, 0x08], [None, DEST] + [None] * 14,
                            regs={0: 0x2001})

    def test_unknown_operand_stays_unknown(self):
        for tool in (tracker, varint):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x0F, 0x59, 0xC8], [None, DEST] + [None] * 14)
                self.assertIsNone(m.xmm[1])

    def test_prefixed_forms_refused(self):
        # 66 0f 59 is mulpd, f2 0f 59 mulsd, f3 0f 59 mulss;
        # f0 lock is #UD and 67h truncates the effective address.
        for tool in (tracker, varint):
            for raw in ([0x66, 0x0F, 0x59, 0xC8],
                        [0xF2, 0x0F, 0x59, 0xC8],
                        [0xF3, 0x0F, 0x59, 0xC8],
                        [0xF0, 0x0F, 0x59, 0xC8],
                        [0x67, 0x0F, 0x59, 0x08]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    with self.assertRaises(Exception):
                        machine(tool, raw, [SRC, DEST] + [None] * 14,
                                regs={0: 0x2000})


if __name__ == "__main__":
    unittest.main()
