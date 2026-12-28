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


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


FORMS = ((0x58, "addss"), (0x59, "mulss"), (0x5C, "subss"), (0x5D, "minss"),
         (0x5E, "divss"), (0x5F, "maxss"))
UPPER = flt(0.0, 7.0, 8.0, 9.0)


def code(opcode):
    return [0xF3, 0x0F, opcode, 0xC1]


class ScalarSingleTests(unittest.TestCase):
    def test_decode_all_six(self):
        for opcode, op in FORMS:
            with self.subTest(op=op):
                ins = dec(x86_115, code(opcode))
                self.assertEqual((ins.op, ins.width, ins.size), (op, 4, 4))
                self.assertEqual((ins.a, ins.b), (("x", 0), ("x", 1)))

    def test_decode_requires_f3(self):
        # 66 0F 5x are the packed double forms (or undecodable), never the scalar single ones.
        for opcode, op in FORMS:
            with self.subTest(op=op):
                try:
                    ins = dec(x86_115, [0x66, 0x0F, opcode, 0xC1])
                except Exception:
                    continue
                self.assertNotEqual(ins.op, op)

    def test_addss_subss_mulss_divss_low_lane_only(self):
        cases = ((0x58, 1.5, 2.25, 3.75), (0x5C, 1.5, 2.25, -0.75),
                 (0x59, 1.5, -2.0, -3.0), (0x5E, 1.0, 4.0, 0.25))
        for opcode, left, right, expected in cases:
            with self.subTest(opcode=hex(opcode)):
                m = run(x86_115, code(opcode), {0: UPPER | f32(left), 1: flt(right)})
                self.assertEqual(m.xmm[0], UPPER | f32(expected))

    def test_divide_by_zero_gives_signed_infinity(self):
        m = run(x86_115, code(0x5E), {0: UPPER | f32(-1.0), 1: flt(0.0)})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFF800000)
        m = run(x86_115, code(0x5E), {0: UPPER | f32(1.0), 1: flt(0.0)})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000)

    def test_minss_and_maxss(self):
        m = run(x86_115, code(0x5D), {0: UPPER | f32(2.0), 1: flt(1.0)})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(1.0))
        m = run(x86_115, code(0x5F), {0: UPPER | f32(2.0), 1: flt(1.0)})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(2.0))

    def test_minss_returns_the_source_for_nan_and_equal_zeros(self):
        nan = 0x7FC00000
        m = run(x86_115, code(0x5D), {0: UPPER | f32(1.0), 1: (0 << 32) | nan})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, nan)
        m = run(x86_115, code(0x5D), {0: UPPER | 0, 1: flt(-0.0)})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(-0.0))

    def test_signaling_nan_input_is_quieted(self):
        snan = 0x7F800001
        m = run(x86_115, code(0x58), {0: UPPER | f32(1.0), 1: flt(0.0) | snan})
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, snan | 0x400000)


if __name__ == "__main__":
    unittest.main()
