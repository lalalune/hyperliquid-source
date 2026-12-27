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


ROUNDPS = [0x66, 0x0F, 0x3A, 0x08, 0xD1, 0x00]
ROUNDPD = [0x66, 0x0F, 0x3A, 0x09, 0xD1, 0x01]
ROUNDSS = [0x66, 0x0F, 0x3A, 0x0A, 0xD1, 0x03]
ROUNDSD = [0x66, 0x0F, 0x3A, 0x0B, 0xD1, 0x02]


def f32(value):
    return int.from_bytes(__import__("struct").pack("<f", value), "little")


def f64(value):
    return int.from_bytes(__import__("struct").pack("<d", value), "little")


class RoundTests(unittest.TestCase):
    def test_decode_all_four(self):
        for raw, op in ((ROUNDPS, "roundps"), (ROUNDPD, "roundpd"),
                        (ROUNDSS, "roundss"), (ROUNDSD, "roundsd")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x3A, 0x08, 0xC1, 0x00])

    def test_roundps_nearest_even_packs_four_lanes(self):
        src = pack([f32(1.5), f32(2.5), f32(-1.5), f32(3.7)], 4)
        m = run(x86_115, ROUNDPS, {1: src, 2: 0})
        self.assertEqual(m.xmm[2], pack([f32(2.0), f32(2.0), f32(-2.0), f32(4.0)], 4))

    def test_roundps_floor_and_ceil(self):
        src = pack([f32(1.7), f32(-1.2), f32(2.0), f32(-0.5)], 4)
        m = run(x86_115, [0x66, 0x0F, 0x3A, 0x08, 0xD1, 0x01], {1: src, 2: 0})
        self.assertEqual(m.xmm[2], pack([f32(1.0), f32(-2.0), f32(2.0), f32(-1.0)], 4))
        m = run(x86_115, [0x66, 0x0F, 0x3A, 0x08, 0xD1, 0x02], {1: src, 2: 0})
        self.assertEqual(m.xmm[2], pack([f32(2.0), f32(-1.0), f32(2.0), f32(0.0)], 4))

    def test_roundpd_uses_supplied_lane_bits(self):
        m = run(x86_115, ROUNDPD, {1: pack([f64(1.25), f64(-2.75)], 8), 2: 0})
        self.assertEqual(m.xmm[2], pack([f64(1.0), f64(-3.0)], 8))

    def test_roundss_keeps_the_upper_96_bits(self):
        high = pack([0, 0xDEAD, 0xBEEF, 0xF00D], 4)
        m = run(x86_115, ROUNDSS, {1: f32(1.4), 2: high})
        self.assertEqual(m.xmm[2], high | 0x3F800000)   # 1.4 -> 1.0 in binary32
        # note the high lanes stay put; only the low dword is rounded


if __name__ == "__main__":
    unittest.main()
