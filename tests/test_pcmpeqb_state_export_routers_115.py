#!/usr/bin/env python3
"""PCMPEQB 66 0F 74 in the two state-export router interpreters (#115)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import state_export_route115 as route  # noqa: E402
import state_export_sibling_router_115 as sibling  # noqa: E402

BASE = 0x10000
SCRATCH = 0x20000  # 16-byte aligned


class FakeImage:
    def __init__(self, code):
        self.data = code
        self.text_va, self.text_off, self.text_size = BASE, 0, len(code)
        self.rodata = (0, 0, 0)
        self.cache = {}

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - BASE, va)
        return self.cache[va]

    def read_only(self, va):
        return None


def machine(cls, code):
    m = object.__new__(cls)
    cpu.Machine.__init__(m, FakeImage(code))
    m.pc = BASE
    return m


CLASSES = (sibling.Rig, route.StubMachine)
DST = bytes(range(16))
SRC = bytes([0, 9, 2, 9, 4, 9, 6, 9, 8, 9, 10, 9, 12, 9, 14, 9])
WANT = bytes(0xFF if a == b else 0x00 for a, b in zip(DST, SRC))


class Pcmpeqb(unittest.TestCase):
    def test_register_source_both(self):
        for cls in CLASSES:
            m = machine(cls, bytes.fromhex("660f74ca"))  # pcmpeqb xmm1, xmm2
            m.xmm[1], m.xmm[2] = DST, SRC
            m.flags = [True, False, True, False, True]
            m.step()
            self.assertEqual(m.xmm[1], WANT)
            self.assertEqual(m.xmm[2], SRC)
            self.assertEqual(m.flags, [True, False, True, False, True])
            self.assertEqual(m.pc, BASE + 4)

    def test_memory_source_aligned_both(self):
        for cls in CLASSES:
            # pcmpeqb xmm0, [rax]
            m = machine(cls, bytes.fromhex("660f7400"))
            m.set_reg(cpu.RAX, SCRATCH)
            m.xmm[0] = DST
            for i, b in enumerate(SRC):
                m.mem[SCRATCH + i] = b
            m.step()
            self.assertEqual(m.xmm[0], WANT)

    def test_memory_source_unaligned_refused_both(self):
        for cls in CLASSES:
            m = machine(cls, bytes.fromhex("660f7400"))
            m.set_reg(cpu.RAX, SCRATCH + 1)
            m.xmm[0] = DST
            with self.assertRaises(cpu.ToolError):
                m.step()

    def test_unknown_stays_unknown_both(self):
        for cls in CLASSES:
            m = machine(cls, bytes.fromhex("660f74ca"))
            m.xmm[1], m.xmm[2] = DST, None
            m.step()
            self.assertIsNone(m.xmm[1])
            m = machine(cls, bytes.fromhex("660f7400"))  # unset scratch
            m.set_reg(cpu.RAX, SCRATCH)
            m.xmm[0] = DST
            m.step()
            self.assertIsNone(m.xmm[0])

    def test_rex_r_extends_destination_both(self):
        for cls in CLASSES:
            # pcmpeqb xmm9, xmm2
            m = machine(cls, bytes.fromhex("66440f74ca"))
            m.xmm[9], m.xmm[2] = DST, SRC
            m.step()
            self.assertEqual(m.xmm[9], WANT)

    def test_mmx_and_rep_forms_refused_both(self):
        for code in ("0f74ca", "f3660f74ca", "f2660f74ca"):
            for cls in CLASSES:
                m = machine(cls, bytes.fromhex(code))
                m.xmm[1], m.xmm[2] = DST, SRC
                with self.assertRaises(cpu.ToolError):
                    m.step()


if __name__ == "__main__":
    unittest.main()
