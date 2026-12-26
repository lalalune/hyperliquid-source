import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as rate  # noqa: E402
import book_slab_link_115 as slab  # noqa: E402

VA = 0x1000
MODULES = (rate, slab)


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def pack(lanes):
    return sum(lane << (32 * i) for i, lane in enumerate(lanes))


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def bytes_at(self, va, n):
        return bytes(self.data.get(va + i, 0) for i in range(n))

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, dst, src=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[3] = 0x2000  # rbx, the memory base
    emu.xmm = [0] * 16
    emu.xmm[1] = dst
    emu.xmm[2] = src
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class DivpsTests(unittest.TestCase):
    def test_decode_forms_and_siblings(self):
        for mod in MODULES:
            # divps %xmm2,%xmm1 / divps (%rbx),%xmm1 (gcc encodings).
            row = decode(mod, bytes.fromhex("0f5eca"))
            self.assertEqual((row.op, row.width, row.size),
                             ("divps", 16, 3))
            self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))
            self.assertEqual(decode(mod, bytes.fromhex("440f5eca")).a,
                             ("x", 9))  # REX.R extends destination
            self.assertEqual(decode(mod, bytes.fromhex("0f5e0b")).b[0],
                             "m")
            # Prefixed siblings keep their own meanings.
            self.assertEqual(decode(mod, bytes.fromhex("660f5eca")).op,
                             "divpd")
            self.assertEqual(decode(mod, bytes.fromhex("f30f5eca")).op,
                             "divss")
            self.assertEqual(decode(mod, bytes.fromhex("f20f5eca")).op,
                             "divsd")

    def test_execute_lanes_flags_and_source_preserved(self):
        for mod in MODULES:
            dst = pack([f32(6.0), f32(-7.0), f32(1.0), f32(0.0)])
            src = pack([f32(2.0), f32(2.0), f32(4.0), f32(-5.0)])
            emu, _ = run(mod, bytes.fromhex("0f5eca"), dst, src)
            self.assertEqual(emu.xmm[1], pack(
                [f32(3.0), f32(-3.5), f32(0.25), 0x80000000]))
            self.assertEqual(emu.xmm[2], src)
            self.assertTrue(emu.cf and emu.of and emu.zf and emu.sf
                            and emu.pf and emu.af)

    def test_execute_memory_nan_overflow_and_zero_divisor(self):
        for mod in MODULES:
            dst = pack([f32(1.0), f32(0.0), 0x7F800001, f32(3.0e38)])
            mem = pack([f32(0.0), f32(0.0), f32(2.0), f32(0.5)])
            emu, _ = run(mod, bytes.fromhex("0f5e0b"), dst, mem=mem)
            # +inf, indefinite QNaN (0/0), sNaN quieted, overflow +inf.
            self.assertEqual(emu.xmm[1], pack(
                [0x7F800000, 0xFFC00000, 0x7FC00001, 0x7F800000]))
            self.assertEqual(emu.memory.read(0x2000, 16), mem)


if __name__ == "__main__":
    unittest.main()
