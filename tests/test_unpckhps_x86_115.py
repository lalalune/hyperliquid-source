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


def flt(*lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i) for i, v in enumerate(lanes))


def dbl(*lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(lanes))


UNPCKHPS = [0x0F, 0x15, 0xC1]
UNPCKHPD = [0x66, 0x0F, 0x15, 0xC1]


class UnpckhpsTests(unittest.TestCase):
    def test_decode_unpckhps_and_unpckhpd(self):
        ins = dec(x86_115, UNPCKHPS)
        self.assertEqual((ins.op, ins.width, ins.size), ("unpckhps", 16, 3))
        self.assertEqual((ins.a, ins.b), (("x", 0), ("x", 1)))
        ins = dec(x86_115, UNPCKHPD)
        self.assertEqual((ins.op, ins.width), ("unpckhpd", 16))

    def test_interleaves_the_high_two_singles(self):
        m = run(x86_115, UNPCKHPS, {0: flt(1.0, 2.0, 3.0, 4.0), 1: flt(10.0, 20.0, 30.0, 40.0)})
        self.assertEqual(m.xmm[0], flt(3.0, 30.0, 4.0, 40.0))

    def test_low_lanes_of_the_source_are_ignored(self):
        m = run(x86_115, UNPCKHPS, {0: flt(9.0, 9.0, 1.0, 2.0), 1: flt(9.0, 9.0, 3.0, 4.0)})
        self.assertEqual(m.xmm[0], flt(1.0, 3.0, 2.0, 4.0))

    def test_unpckhpd_still_interleaves_the_high_doubles(self):
        m = run(x86_115, UNPCKHPD, {0: dbl(1.0, 2.0), 1: dbl(3.0, 4.0)})
        self.assertEqual(m.xmm[0], dbl(2.0, 4.0))

    def test_memory_source_reads_the_high_lanes(self):
        m = run(x86_115, [0x0F, 0x15, 0x01], {0: flt(1.0, 2.0, 3.0, 4.0)})
        # rcx=0 points at zeroed memory, so the high source lanes are 0.0
        self.assertEqual(m.xmm[0], flt(3.0, 0.0, 4.0, 0.0))


if __name__ == "__main__":
    unittest.main()
