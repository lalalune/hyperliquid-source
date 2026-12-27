#!/usr/bin/env python3
"""Aligned-SSE m128 sources in the order value/host interpreters (#115).

PCMPEQB (66 0F 74) occurs in the named bodies of both tools
(order_value_lookups record lookup 0x2a8a770: 66 0f 74 c8 at 0x2a8a7a3,
66 0f db d1 pand at 0x2a8a7b7; order_host_checks hashbrown probe
0x3ed2180: 66 0f 60 c0 punpcklbw at 0x3ed21a2, 66 0f 76 c9 pcmpeqd at
0x3ed21b5, 66 0f 74 d8 pcmpeqb at 0x3ed21c8).  The m128 form of these
packed-integer instructions requires a 16-byte aligned source (#GP
otherwise); both interpreters silently read an unaligned m128 source.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import order_host_checks_115 as host  # noqa: E402
import order_value_lookups_115 as value  # noqa: E402

BASE = 0x10000
SCRATCH = 0x20000  # 16-byte aligned
CLASSES = (value.Machine, host.Machine)
DST = bytes(range(16))
SRC = bytes([0, 9, 2, 9, 4, 9, 6, 9, 8, 9, 10, 9, 12, 9, 14, 9])
WANT = bytes(0xFF if a == b else 0x00 for a, b in zip(DST, SRC))


class FakeImage:
    def __init__(self, code):
        self.data = code
        self.text_va, self.text_off, self.text_size = BASE, 0, len(code)
        self.rodata = (0, 0, 0)
        self.cache = {}
        self.slots = {}

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - BASE, va)
        return self.cache[va]

    def read_only(self, va):
        return None


def machine(cls, code):
    m = cls(FakeImage(code), {})
    m.pc = BASE
    return m


class PcmpeqbM128Align(unittest.TestCase):
    def test_register_source_both(self):
        for cls in CLASSES:
            m = machine(cls, bytes.fromhex("660f74ca"))  # pcmpeqb xmm1, xmm2
            m.xmm[1], m.xmm[2] = DST, SRC
            m.flags = [True, False, True, False, True]
            m.step()
            self.assertEqual(m.xmm[1], WANT)
            self.assertEqual(m.flags, [True, False, True, False, True])

    def test_memory_source_aligned_both(self):
        for cls in CLASSES:
            m = machine(cls, bytes.fromhex("660f7400"))  # pcmpeqb xmm0, [rax]
            m.set_reg(cpu.RAX, SCRATCH)
            m.xmm[0] = DST
            for i, b in enumerate(SRC):
                m.mem[SCRATCH + i] = b
            m.step()
            self.assertEqual(m.xmm[0], WANT)

    def test_memory_source_unaligned_refused_both(self):
        for cls in CLASSES:
            for off in (1, 8, 15):
                m = machine(cls, bytes.fromhex("660f7400"))
                m.set_reg(cpu.RAX, SCRATCH + off)
                m.xmm[0] = DST
                for i, b in enumerate(SRC):
                    m.mem[SCRATCH + off + i] = b
                with self.assertRaises((cpu.ToolError, value.ToolError, host.ToolError)):
                    m.step()
                self.assertEqual(m.xmm[0], DST)  # destination untouched

    def test_pand_unaligned_refused_value(self):
        m = machine(value.Machine, bytes.fromhex("660fdb00"))  # pand xmm0, [rax]
        m.set_reg(cpu.RAX, SCRATCH + 1)
        m.xmm[0] = DST
        for i, b in enumerate(SRC):
            m.mem[SCRATCH + 1 + i] = b
        with self.assertRaises((cpu.ToolError, value.ToolError, host.ToolError)):
            m.step()

    def test_punpcklbw_unaligned_refused_host(self):
        m = machine(host.Machine, bytes.fromhex("660f6000"))  # punpcklbw xmm0, [rax]
        m.set_reg(cpu.RAX, SCRATCH + 1)
        m.xmm[0] = DST
        for i, b in enumerate(SRC):
            m.mem[SCRATCH + 1 + i] = b
        with self.assertRaises((cpu.ToolError, value.ToolError, host.ToolError)):
            m.step()


if __name__ == "__main__":
    unittest.main()
