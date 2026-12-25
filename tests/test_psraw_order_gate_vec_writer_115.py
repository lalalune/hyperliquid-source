#!/usr/bin/env python3
"""PSRAW (66 0F E1) in the order-gate and Vec-writer x86 interpreters (#115)."""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import order_gate_checks_115 as gate  # noqa: E402
import re009_vec_writer_serializers_115 as vec  # noqa: E402

LANES = (0x8000, 0x7fff, 0xfff0, 0x4000, 0x8001, 0x0001, 0xff00, 0x1234)
BASE = 0x1000


def shifted(count):
    eff = min(count, 15)
    return tuple((((lane - 0x10000 if lane & 0x8000 else lane) >> eff) & 0xffff) for lane in LANES)


class GateImage:
    slots = {}

    def __init__(self, code):
        self.data = code + bytes(32)

    def fetch(self, va):
        return cpu.decode(self.data, va - BASE, va)

    def read_only(self, va):
        return None


def gate_run(code, count=4, dest=1, src=2):
    m = gate.Machine(GateImage(code), {})
    m.pc = BASE
    m.flags = [True, False, True, False, True]
    m.xmm[dest] = struct.pack("<8H", *LANES)
    m.xmm[src] = struct.pack("<Q", count) + bytes(8)
    return m


class VecImage:
    relative = {}

    def __init__(self, code):
        self.code_bytes = code + bytes(32)

    def code(self, va, size):
        return self.code_bytes[va - BASE:va - BASE + size]

    def read(self, at, size):
        return bytes(size)

    def section_of(self, at):
        return (None,)


def vec_run(code, count=4, dest=1, src=2):
    m = vec.Mach(VecImage(code))
    m.zf, m.sf, m.cf, m.pf = True, False, True, False
    m.xmm[dest] = int.from_bytes(struct.pack("<8H", *LANES), "little")
    m.xmm[src] = count
    return m


class PsrawTest(unittest.TestCase):
    def test_register_counts_and_flags(self):
        for count in (0, 1, 4, 15, 16, 63, (1 << 64) - 1):
            code = bytes.fromhex("660fe1ca")
            g = gate_run(code, count)
            g.step()
            self.assertEqual(struct.unpack("<8H", g.xmm[1]), shifted(count))
            self.assertEqual(g.flags, [True, False, True, False, True])
            self.assertEqual(g.pc, BASE + 4)
            v = vec_run(code, count)
            self.assertEqual(v.step(BASE), BASE + 4)
            self.assertEqual(struct.unpack("<8H", v.xmm[1].to_bytes(16, "little")), shifted(count))
            self.assertEqual((v.zf, v.sf, v.cf, v.pf), (True, False, True, False))

    def test_unaligned_memory_source(self):
        code = bytes.fromhex("660fe108")  # psraw xmm1, [rax]
        g = gate_run(code)
        g.set_reg(cpu.RAX, 0x2001)
        for i, b in enumerate(struct.pack("<Q", 4) + bytes(8)):
            g.mem[0x2001 + i] = b
        g.step()
        self.assertEqual(struct.unpack("<8H", g.xmm[1]), shifted(4))
        v = vec_run(code)
        v.add_region(0x2000, 0x100, b"\x00" + struct.pack("<Q", 4) + bytes(8))
        v.regs[0] = 0x2001
        v.step(BASE)
        self.assertEqual(struct.unpack("<8H", v.xmm[1].to_bytes(16, "little")), shifted(4))

    def test_rex_dest_and_source(self):
        code = bytes.fromhex("66450fe1ca")  # psraw xmm9, xmm10
        g = gate_run(code, dest=9, src=10)
        g.step()
        self.assertEqual(struct.unpack("<8H", g.xmm[9]), shifted(4))
        v = vec_run(code, dest=9, src=10)
        v.step(BASE)
        self.assertEqual(struct.unpack("<8H", v.xmm[9].to_bytes(16, "little")), shifted(4))

    def test_mmx_and_rep_forms_refused(self):
        for code in ("0fe1ca", "f2660fe1ca", "66f20fe1ca", "f3660fe1ca", "66f30fe1ca"):
            raw = bytes.fromhex(code)
            with self.assertRaises(Exception):
                gate_run(raw).step()
            with self.assertRaises(Exception):
                vec_run(raw).step(BASE)


if __name__ == "__main__":
    unittest.main()
