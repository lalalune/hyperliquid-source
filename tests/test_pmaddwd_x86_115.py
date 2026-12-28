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


PMADDWD = [0x66, 0x0F, 0xF5, 0xD1]


class PmaddwdTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PMADDWD)
        self.assertEqual((ins.op, ins.width), ("pmaddwd", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xF5, 0xC1])

    def test_pairs_of_signed_words_sum_into_dwords(self):
        # lane0: 2*3 + (-1)*4 = 2 ; lane1: (0x7FFF*1) + (0x8000*1) = 0xFFFF
        m = run(x86_115, PMADDWD, {1: pack([2, 0xFFFF, 0x7FFF, 0x8000], 2),
                                   2: pack([3, 4, 1, 1], 2)})
        self.assertEqual(m.xmm[2], pack([2, 0xFFFFFFFF], 4))

    def test_negative_products_cancel(self):
        m = run(x86_115, PMADDWD, {1: pack([0xFFFE, 2, 0, 0], 2), 2: pack([3, 3, 0, 0], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, 0)

    def test_saturating_0x8000_case_wraps_to_dword(self):
        m = run(x86_115, PMADDWD, {1: pack([0x8000, 0x8000, 0, 0], 2), 2: pack([0x8000, 0x8000, 0, 0], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, 0x80000000)


if __name__ == "__main__":
    unittest.main()
