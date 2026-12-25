#!/usr/bin/env python3
"""PSUBB (66 0F F8) in the varint-size-state/tracker-lookup #115 emulators.

The varint size-state interpreter (node #115 size-counter sites
0x29360e0, 0x58220e0, 0x5822160, 0x5822850, 0x5822b90) and the hash
signature tracker interpreter (node #115 abci bodies 0x2bafce0,
0x2baff80, 0x27605d0, 0x27604d0) both refused 66 0F F8: neither
two_byte path modelled psubb and the shared evaluator falls through
to "not modelled". PSUBB subtracts sixteen byte lanes with wraparound;
a legacy SSE m128 operand must be 16-byte aligned and an unknown
operand keeps the result unknown.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import tracker_lookup_watermark_115 as tracker  # noqa: E402
import varint_size_state_115 as varint  # noqa: E402

ENTRY = 0x1000
DEST = bytes(range(0xF0, 0x100))
SRC = bytes(range(0x0F, 0x100, 0x10))
EXPECT = bytes((a - b) & 0xFF for a, b in zip(DEST, SRC))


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
    m.two_byte(insn, insn.key, 16, (insn.rex & 4) << 1, ENTRY)
    return m


class PsubbTests(unittest.TestCase):
    def test_register_source_wraps_per_byte(self):
        # 66 0f f8 c8: psubb xmm1, xmm0
        for tool in (varint, tracker):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x0F, 0xF8, 0xC8], [SRC, DEST] + [None] * 14)
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[0], SRC)

    def test_aligned_memory_source(self):
        # 66 0f f8 08: psubb xmm1, [rax]
        # varint's qualified fields hold no aligned m128 cell; tracker covers memory.
        for tool, at in ((tracker, 0x2000),):
            with self.subTest(tool=tool.__name__):
                mem = {at + i: b for i, b in enumerate(SRC)}
                m = machine(tool, [0x66, 0x0F, 0xF8, 0x08], [None, DEST] + [None] * 14,
                            mem=mem, regs={0: at})
                self.assertEqual(m.xmm[1], EXPECT)

    def test_unaligned_memory_refused(self):
        for tool in (varint, tracker):
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(Exception):
                    machine(tool, [0x66, 0x0F, 0xF8, 0x08], [None, DEST] + [None] * 14,
                            regs={0: 0x2001})

    def test_unknown_operand_stays_unknown(self):
        for tool in (varint, tracker):
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x0F, 0xF8, 0xC8], [None, DEST] + [None] * 14)
                self.assertIsNone(m.xmm[1])

    def test_lock_and_addrsize_prefixes_refused(self):
        # f0 66 0f f8 c8 is #UD (lock on PSUBB); 67h truncates the
        # effective address to 32 bits, which operand() does not model.
        for tool in (varint, tracker):
            for raw in ([0xF0, 0x66, 0x0F, 0xF8, 0xC8],
                        [0x66, 0xF0, 0x0F, 0xF8, 0xC8],
                        [0x67, 0x66, 0x0F, 0xF8, 0xC8],
                        [0x67, 0x66, 0x0F, 0xF8, 0x08]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    with self.assertRaises(Exception):
                        machine(tool, raw, [SRC, DEST] + [None] * 14,
                                regs={0: 0x2000})

    def test_mmx_and_rep_forms_refused(self):
        # 0f f8 c8 is MMX psubb (no 66h); f3 66 0f f8 c8 is not psubb.
        for tool in (varint, tracker):
            for raw in ([0x0F, 0xF8, 0xC8], [0xF3, 0x66, 0x0F, 0xF8, 0xC8]):
                with self.subTest(tool=tool.__name__, raw=raw):
                    with self.assertRaises(Exception):
                        machine(tool, raw, [SRC, DEST] + [None] * 14)


if __name__ == "__main__":
    unittest.main()
