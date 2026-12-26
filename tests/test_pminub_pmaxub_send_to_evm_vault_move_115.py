#!/usr/bin/env python3
"""PMINUB/PMAXUB (66 0F DA/DE) in the send-to-evm/vault-move #115 emulators.

The send_to_evm_data pretty-JSON interpreter (node #115 send_data_json
0x22f2810 with entry bodies 0x25ac6f0, 0x2590810, 0x25a3fb0,
0x2591f70 and serde_json helpers 0x26077c0, 0x25bf330, 0x232b070)
and the vault move interpreter (node #115 vault move core 0x44ae810
with helpers 0x421a3c0, 0x421a520, 0x14ca350, 0x45578e0) both
refused 66 0F DA/DE: neither decoder modelled pminub/pmaxub, so
both raised "unsupported opcode". PMINUB/PMAXUB take the per-byte
unsigned min/max of sixteen lanes; a legacy SSE m128 operand must
be 16-byte aligned and flags are untouched.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import send_to_evm_data_json_115 as send  # noqa: E402
import vault_move_115 as vault  # noqa: E402

ENTRY = 0x1000
DEST = bytes(range(0xF0, 0x100))
SRC = bytes(range(0x0F, 0x100, 0x10))
EXPECT = {0xDA: bytes(min(a, b) for a, b in zip(DEST, SRC)),
          0xDE: bytes(max(a, b) for a, b in zip(DEST, SRC))}
TOOLS = (send, vault)


class FakeImage:
    def __init__(self, raw):
        self.raw = bytes(raw) + bytes(16)
        self.relative = {}

    def code(self, va, n):
        return self.raw[:n]

    def section_of(self, at):
        return (None,)

    def read(self, at, size):
        return bytes(size)


def machine(tool, raw, xmm, mem=None, regs=None):
    m = tool.Machine(FakeImage(raw))
    m.xmm = list(xmm)
    if mem:
        at, content = mem
        m.add_region(at, 0x100, content)
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    m.step(ENTRY)
    return m


def as_int(raw):
    return int.from_bytes(raw, "little")


class PminubPmaxubTests(unittest.TestCase):
    def test_register_source_per_byte(self):
        # 66 0f da c8: pminub xmm1, xmm0 ; 66 0f de c8: pmaxub xmm1, xmm0
        for tool in TOOLS:
            for op in (0xDA, 0xDE):
                with self.subTest(tool=tool.__name__, op=op):
                    m = machine(tool, [0x66, 0x0F, op, 0xC8],
                                [as_int(SRC), as_int(DEST)] + [0] * 14)
                    self.assertEqual(m.xmm[1], as_int(EXPECT[op]))
                    self.assertEqual(m.xmm[0], as_int(SRC))

    def test_aligned_memory_source(self):
        # 66 0f da 08: pminub xmm1, [rax] ; 66 0f de 08: pmaxub xmm1, [rax]
        for tool in TOOLS:
            for op in (0xDA, 0xDE):
                with self.subTest(tool=tool.__name__, op=op):
                    m = machine(tool, [0x66, 0x0F, op, 0x08],
                                [0, as_int(DEST)] + [0] * 14,
                                mem=(0x2000, SRC), regs={0: 0x2000})
                    self.assertEqual(m.xmm[1], as_int(EXPECT[op]))

    def test_unaligned_memory_refused(self):
        for tool in TOOLS:
            for op in (0xDA, 0xDE):
                with self.subTest(tool=tool.__name__, op=op):
                    with self.assertRaises(Exception):
                        machine(tool, [0x66, 0x0F, op, 0x08],
                                [0, as_int(DEST)] + [0] * 14,
                                mem=(0x2000, SRC), regs={0: 0x2001})

    def test_flags_untouched(self):
        for tool in TOOLS:
            for op in (0xDA, 0xDE):
                with self.subTest(tool=tool.__name__, op=op):
                    m = tool.Machine(FakeImage([0x66, 0x0F, op, 0xC8]))
                    m.xmm = [as_int(SRC), as_int(DEST)] + [0] * 14
                    m.zf, m.sf, m.cf, m.pf = True, True, True, True
                    m.step(ENTRY)
                    self.assertEqual((m.zf, m.sf, m.cf, m.pf),
                                     (True, True, True, True))

    def test_mmx_and_rep_forms_refused(self):
        # 0f da c8 is MMX pminub (no 66h); f3 66 0f da c8 is not pminub.
        for tool in TOOLS:
            for op in (0xDA, 0xDE):
                for raw in ([0x0F, op, 0xC8], [0xF3, 0x66, 0x0F, op, 0xC8]):
                    with self.subTest(tool=tool.__name__, op=op, raw=raw):
                        with self.assertRaises(Exception):
                            machine(tool, raw,
                                    [as_int(SRC), as_int(DEST)] + [0] * 14)


if __name__ == "__main__":
    unittest.main()
