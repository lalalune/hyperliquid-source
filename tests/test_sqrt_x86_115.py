import struct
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


def dbl(*lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(lanes))


def flt(*lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i) for i, v in enumerate(lanes))


SQRTPS = [0x0F, 0x51, 0xC1]
SQRTPD = [0x66, 0x0F, 0x51, 0xC1]
SQRTSS = [0xF3, 0x0F, 0x51, 0xC1]
SQRTSD = [0xF2, 0x0F, 0x51, 0xC1]
INDEF_D = 0xFFF8000000000000
INDEF_S = 0xFFC00000


class SqrtTests(unittest.TestCase):
    def test_decode_all_four_forms(self):
        for raw, op, width in ((SQRTPS, "sqrtps", 16), (SQRTPD, "sqrtpd", 16),
                               (SQRTSS, "sqrtss", 4), (SQRTSD, "sqrtsd", 8)):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width, ins.size), (op, width, 3 if op == "sqrtps" else 4))
                self.assertEqual((ins.a, ins.b), (("x", 0), ("x", 1)))

    def test_decode_memory_source(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x51, 0x01])
        self.assertEqual(ins.op, "sqrtpd")
        self.assertEqual(ins.b[0], "m")
        self.assertEqual(ins.size, 4)

    def test_rejects_both_f2_and_f3(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0xF2, 0xF3, 0x0F, 0x51, 0xC1])

    def test_sqrtpd_takes_both_lanes(self):
        m = run(x86_115, SQRTPD, {1: dbl(9.0, 16.0)})
        self.assertEqual(m.xmm[0], dbl(3.0, 4.0))

    def test_sqrtps_takes_all_four_lanes(self):
        m = run(x86_115, SQRTPS, {1: flt(4.0, 9.0, 16.0, 25.0)})
        self.assertEqual(m.xmm[0], flt(2.0, 3.0, 4.0, 5.0))

    def test_sqrtsd_keeps_the_high_lane(self):
        m = run(x86_115, SQRTSD, {0: dbl(0.0, 7.5), 1: dbl(25.0, 100.0)})
        self.assertEqual(m.xmm[0], dbl(5.0, 7.5))

    def test_sqrtss_keeps_the_other_single_lanes(self):
        m = run(x86_115, SQRTSS, {0: flt(7.0, 8.0, 9.0, 10.0), 1: flt(9.0, 1.0, 1.0, 1.0)})
        self.assertEqual(m.xmm[0], flt(3.0, 8.0, 9.0, 10.0))

    def test_negative_input_gives_the_indefinite(self):
        m = run(x86_115, SQRTPD, {1: dbl(-4.0, -0.0)})
        self.assertEqual(m.xmm[0], INDEF_D | dbl(-0.0, 0.0) << 64)
        m = run(x86_115, SQRTPS, {1: flt(-1.0, float("inf"), 0.0, 1.0)})
        self.assertEqual(m.xmm[0], flt(0.0, float("inf"), 0.0, 1.0) & ~0xFFFFFFFF | INDEF_S)

    def test_square_root_of_zero_infinity_and_nan(self):
        m = run(x86_115, SQRTPD, {1: dbl(float("inf"), 0.0)})
        self.assertEqual(m.xmm[0], dbl(float("inf"), 0.0))
        quiet = 0x7FF8000000000000
        m = run(x86_115, SQRTPD, {1: dbl(struct.unpack("<d", struct.pack("<Q", quiet))[0], 4.0)})
        self.assertEqual(m.xmm[0], dbl(struct.unpack("<d", struct.pack("<Q", quiet))[0], 2.0))


if __name__ == "__main__":
    unittest.main()
