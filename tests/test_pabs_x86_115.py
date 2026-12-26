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


PABSB = [0x66, 0x0F, 0x38, 0x1C, 0xD1]
PABSW = [0x66, 0x0F, 0x38, 0x1D, 0xD1]
PABSD = [0x66, 0x0F, 0x38, 0x1E, 0xD1]


class PabsTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op in ((PABSB, "pabsb"), (PABSW, "pabsw"), (PABSD, "pabsd")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x1C, 0xC1])

    def test_byte_abs_keeps_minimum_value_unchanged(self):
        m = run(x86_115, PABSB, {1: pack([0x80, 0xFF, 0x05, 0x00], 1), 2: 0xFFFF})
        self.assertEqual(m.xmm[2], pack([0x80, 0x01, 0x05, 0x00], 1))

    def test_word_abs(self):
        m = run(x86_115, PABSW, {1: pack([0x8000, 0xFFFE, 0x0007], 2), 2: 0})
        self.assertEqual(m.xmm[2], pack([0x8000, 0x0002, 0x0007], 2))

    def test_dword_abs(self):
        m = run(x86_115, PABSD, {1: pack([0x80000000, 0xFFFFFFF5, 0x10], 4), 2: 0})
        self.assertEqual(m.xmm[2], pack([0x80000000, 11, 0x10], 4))


if __name__ == "__main__":
    unittest.main()
