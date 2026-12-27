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


PSUBSB = [0x66, 0x0F, 0xE8, 0xD1]
PSUBSW = [0x66, 0x0F, 0xE9, 0xD1]
PSUBUSB = [0x66, 0x0F, 0xD8, 0xD1]
PSUBUSW = [0x66, 0x0F, 0xD9, 0xD1]


class PsubsatTests(unittest.TestCase):
    def test_decode_all_four(self):
        for raw, op in ((PSUBSB, "psubsb"), (PSUBSW, "psubsw"),
                        (PSUBUSB, "psubusb"), (PSUBUSW, "psubusw")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xE8, 0xC1])

    def test_psubsb_saturates_signed_bytes(self):
        m = run(x86_115, PSUBSB, {1: pack([100, 0x80, 1, 0x80], 1),
                                  2: pack([0x80, 100, 2, 0x7F], 1)})
        out = m.xmm[2].to_bytes(16, "little")
        self.assertEqual(out[:4], bytes([0x80, 127, 1, 127]))

    def test_psubsw_saturates_signed_words(self):
        m = run(x86_115, PSUBSW, {1: pack([1, 0x8000, 0x7FFF, 0], 2),
                                  2: pack([0x8000, 1, 0x8000, 5], 2)})
        self.assertEqual(m.xmm[2], pack([0x8000, 0x7FFF, 0x8000, 5], 2))

    def test_psubusb_clamps_below_zero(self):
        m = run(x86_115, PSUBUSB, {1: pack([10, 200, 5, 7], 1), 2: pack([3, 250, 5, 9], 1)})
        self.assertEqual(m.xmm[2].to_bytes(16, "little")[:4], bytes([0, 50, 0, 2]))

    def test_psubusw_clamps_below_zero(self):
        m = run(x86_115, PSUBUSW, {1: pack([10, 0xFFFE], 2), 2: pack([3, 0xFFFF], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([0, 1], 2))


if __name__ == "__main__":
    unittest.main()
