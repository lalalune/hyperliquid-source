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


PMULLD = [0x66, 0x0F, 0x38, 0x40, 0xD1]
PMULDQ = [0x66, 0x0F, 0x38, 0x28, 0xD1]


class PmulldTests(unittest.TestCase):
    def test_decode_both(self):
        for raw, op in ((PMULLD, "pmulld"), (PMULDQ, "pmuldq")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x40, 0xC1])

    def test_pmulld_keeps_the_low_dword_of_each_product(self):
        m = run(x86_115, PMULLD, {1: pack([0x10000, 2], 4), 2: pack([0x10000, 3], 4)})
        self.assertEqual(m.xmm[2], pack([0, 6], 4))

    def test_pmulld_multiplies_signed_dwords(self):
        m = run(x86_115, PMULLD, {1: pack([0xFFFFFFFF, 2], 4), 2: pack([3, 0xFFFFFFFF], 4)})
        # -1 * 3 = -3; 2 * -1 = -2
        self.assertEqual(m.xmm[2], pack([0xFFFFFFFD, 0xFFFFFFFE], 4))

    def test_pmuldq_widens_the_signed_products(self):
        m = run(x86_115, PMULDQ, {1: pack([0x80000000, 7, 2, 3], 4),
                                  2: pack([2, 5, 0xFFFFFFFF, 5], 4)})
        # lanes 0 and 2: (-2^31)*2 = -2^32; 2*(-1) = -2
        self.assertEqual(m.xmm[2], (-(1 << 32) & ((1 << 64) - 1)) | ((-2 & ((1 << 64) - 1)) << 64))


if __name__ == "__main__":
    unittest.main()
