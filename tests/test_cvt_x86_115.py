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


CVTPS2PD = [0x0F, 0x5A, 0xC1]
CVTPD2PS = [0x66, 0x0F, 0x5A, 0xC1]
CVTSD2SS = [0xF2, 0x0F, 0x5A, 0xC1]
CVTSS2SD = [0xF3, 0x0F, 0x5A, 0xC1]


class CvtTests(unittest.TestCase):
    def test_decode_forms(self):
        for raw, op, width in ((CVTPS2PD, "cvtps2pd", 16), (CVTPD2PS, "cvtpd2ps", 16),
                               (CVTSD2SS, "cvtsd2ss", 8), (CVTSS2SD, "cvtss2sd", 4)):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, width))
                self.assertEqual((ins.a, ins.b), (("x", 0), ("x", 1)))

    def test_rejects_both_f2_and_f3(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0xF2, 0xF3, 0x0F, 0x5A, 0xC1])

    def test_cvtps2pd_widens_the_two_low_singles(self):
        m = run(x86_115, CVTPS2PD, {1: flt(1.5, -2.25, 99.0, 99.0)})
        self.assertEqual(m.xmm[0], dbl(1.5, -2.25))

    def test_cvtpd2ps_narrows_and_zeroes_the_high_half(self):
        m = run(x86_115, CVTPD2PS, {1: dbl(1.5, 0.1)})
        self.assertEqual(m.xmm[0], flt(1.5, 0.1))
        self.assertEqual(m.xmm[0] >> 64, 0)

    def test_cvtsd2ss_keeps_the_other_single_lanes(self):
        m = run(x86_115, CVTSD2SS, {0: flt(7.0, 8.0, 9.0, 10.0), 1: dbl(2.0, 5.0)})
        self.assertEqual(m.xmm[0], flt(2.0, 8.0, 9.0, 10.0))

    def test_cvtss2sd_keeps_the_high_qword(self):
        m = run(x86_115, CVTSS2SD, {0: dbl(0.0, 7.5), 1: flt(-4.0, 9.0, 9.0, 9.0)})
        self.assertEqual(m.xmm[0], dbl(-4.0, 7.5))

    def test_sign_and_zero_are_preserved(self):
        m = run(x86_115, CVTPS2PD, {1: flt(-0.0, float("inf"), 0.0, 0.0)})
        self.assertEqual(m.xmm[0], dbl(-0.0, float("inf")))

    def test_double_to_single_rounds_to_nearest_even(self):
        value = 1.0 + 2.0 ** -24
        m = run(x86_115, CVTSD2SS, {0: 0, 1: dbl(value)})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, flt(1.0) & 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
