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


UCOMISS = [0x0F, 0x2E, 0xC1]
COMISS = [0x0F, 0x2F, 0xC1]
COMISD = [0x66, 0x0F, 0x2F, 0xC1]
UCOMISD = [0x66, 0x0F, 0x2E, 0xC1]


class ComisTests(unittest.TestCase):
    def test_decode_forms(self):
        for raw, op, width in ((UCOMISS, "ucomiss", 4), (COMISS, "comiss", 4),
                               (COMISD, "comisd", 8), (UCOMISD, "ucomisd", 8)):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, width))
                self.assertEqual((ins.a, ins.b), (("x", 0), ("x", 1)))

    def test_comiss_below_sets_carry_only(self):
        m = run(x86_115, COMISS, {0: flt(1.0), 1: flt(2.0)})
        self.assertEqual((m.cf, m.pf, m.zf, m.of, m.sf, m.af), (True, False, False, False, False, False))

    def test_comiss_equal_sets_zero(self):
        m = run(x86_115, COMISS, {0: flt(-3.5), 1: flt(-3.5)})
        self.assertEqual((m.cf, m.pf, m.zf), (False, False, True))

    def test_comiss_above_clears_all(self):
        m = run(x86_115, COMISS, {0: flt(4.0), 1: flt(1.0)})
        self.assertEqual((m.cf, m.pf, m.zf), (False, False, False))

    def test_unordered_sets_zero_parity_carry(self):
        for raw, xmm in ((COMISS, {0: flt(float("nan")), 1: flt(1.0)}),
                         (COMISD, {0: dbl(1.0), 1: dbl(float("nan"))})):
            with self.subTest(raw=raw):
                m = run(x86_115, raw, xmm)
                self.assertEqual((m.cf, m.pf, m.zf), (True, True, True))

    def test_comisd_equal_and_below(self):
        m = run(x86_115, COMISD, {0: dbl(0.5), 1: dbl(0.5)})
        self.assertEqual((m.cf, m.pf, m.zf), (False, False, True))
        m = run(x86_115, COMISD, {0: dbl(0.5), 1: dbl(0.25)})
        self.assertEqual((m.cf, m.pf, m.zf), (False, False, False))

    def test_only_the_low_single_lane_is_compared(self):
        m = run(x86_115, UCOMISS, {0: flt(1.0, 99.0, 99.0, 99.0), 1: flt(2.0, -1.0, -1.0, -1.0)})
        self.assertEqual((m.cf, m.pf, m.zf), (True, False, False))

    def test_flags_are_cleared_from_unsupported(self):
        m = run(x86_115, COMISS, {0: flt(1.0), 1: flt(1.0)})
        self.assertEqual(m.unsupported_flags, set())


if __name__ == "__main__":
    unittest.main()
