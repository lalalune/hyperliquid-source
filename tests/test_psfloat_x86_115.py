import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.memory = FakeMemory()
    m.unsupported_flags = set(["stale"])
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


import struct

ADDPS = [0x0F, 0x58, 0xD1]
MULPS = [0x0F, 0x59, 0xD1]
SUBPS = [0x0F, 0x5C, 0xD1]
MINPS = [0x0F, 0x5D, 0xD1]
MAXPS = [0x0F, 0x5F, 0xD1]


def f32(*values):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(values))


class PsfloatTests(unittest.TestCase):
    def test_decode_all(self):
        for raw, op in ((ADDPS, "addps"), (MULPS, "mulps"), (SUBPS, "subps"),
                        (MINPS, "minps"), (MAXPS, "maxps")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_66_prefixed_row_still_decodes_as_pd(self):
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0x58, 0xD1]).op, "addpd")

    def test_addps_adds_four_floats(self):
        m = run(x86_115, ADDPS, {1: f32(2.5, 4.0, 0.0, -1.0), 2: f32(1.5, -2.0, 0.0, 3.0)})
        self.assertEqual(m.xmm[2], f32(4.0, 2.0, 0.0, 2.0))

    def test_mulps_and_subps(self):
        m = run(x86_115, MULPS, {1: f32(4, 5, 6, 2), 2: f32(2, 3, 4, 0.5)})
        self.assertEqual(m.xmm[2], f32(8, 15, 24, 1))
        m = run(x86_115, SUBPS, {1: f32(2, 3, 4, 5), 2: f32(1, 1, 1, 1)})
        self.assertEqual(m.xmm[2], f32(-1, -2, -3, -4))

    def test_minps_and_maxps_pick_per_lane(self):
        left = f32(1.0, 5.0, -3.0, 0.5)
        right = f32(2.0, 3.0, -4.0, 0.25)
        self.assertEqual(run(x86_115, MINPS, {1: right, 2: left}).xmm[2], f32(1.0, 3.0, -4.0, 0.25))
        self.assertEqual(run(x86_115, MAXPS, {1: right, 2: left}).xmm[2], f32(2.0, 5.0, -3.0, 0.5))

    def test_mulps_overflow_saturates_to_infinity(self):
        m = run(x86_115, MULPS, {1: f32(1e30, 0, 0, 0), 2: f32(1e30, 0, 0, 0)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, 0x7F800000)


if __name__ == "__main__":
    unittest.main()
