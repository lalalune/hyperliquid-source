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

CVTDQ2PS = [0x0F, 0x5B, 0xD1]        # cvtdq2ps xmm2, xmm1
CVTPS2DQ = [0x66, 0x0F, 0x5B, 0xD1]  # cvtps2dq xmm2, xmm1
CVTTPS2DQ = [0xF3, 0x0F, 0x5B, 0xD1]  # cvttps2dq xmm2, xmm1


def f32(*values):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(values))


class Cvtdq2psTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op in ((CVTDQ2PS, "cvtdq2ps"), (CVTPS2DQ, "cvtps2dq"),
                        (CVTTPS2DQ, "cvttps2dq")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_f2_prefix_stays_undecodable(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0xF2, 0x0F, 0x5B, 0xC1])

    def test_cvtdq2ps_converts_signed_dwords(self):
        m = run(x86_115, CVTDQ2PS, {1: pack([1, 0xFFFFFFFF, 0, 2], 4), 2: 0})
        self.assertEqual(m.xmm[2], f32(1.0, -1.0, 0.0, 2.0))

    def test_cvtps2dq_rounds_half_to_even(self):
        m = run(x86_115, CVTPS2DQ, {1: f32(1.0, 2.5, -1.5, 3.0), 2: 0})
        self.assertEqual(m.xmm[2], pack([1, 2, 0xFFFFFFFE, 3], 4))

    def test_cvttps2dq_truncates_toward_zero(self):
        m = run(x86_115, CVTTPS2DQ, {1: f32(1.9, -1.9, 2.0, 0.5), 2: 0})
        self.assertEqual(m.xmm[2], pack([1, 0xFFFFFFFF, 2, 0], 4))

    def test_out_of_range_and_nan_produce_the_indefinite_value(self):
        m = run(x86_115, CVTPS2DQ, {1: f32(1e10, float("nan"), -1e10, 7.0), 2: 0})
        self.assertEqual(m.xmm[2], pack([0x80000000, 0x80000000, 0x80000000, 7], 4))


if __name__ == "__main__":
    unittest.main()
