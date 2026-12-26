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


PHSUB = [0x66, 0x0F, 0x38, 0x05, 0xD1]   # phsubw xmm2, xmm1
PHSUBD = [0x66, 0x0F, 0x38, 0x06, 0xD1]  # phsubd xmm2, xmm1
PHSUBSW = [0x66, 0x0F, 0x38, 0x07, 0xD1]  # phsubsw xmm2, xmm1


class PhsubTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op in ((PHSUB, "phsubw"), (PHSUBD, "phsubd"), (PHSUBSW, "phsubsw")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x05, 0xC1])

    def test_phsubw_subtracts_dest_then_source_pairs(self):
        m = run(x86_115, PHSUB, {1: pack([30, 7, 40, 9, 0, 0, 0, 0], 2),
                                 2: pack([10, 3, 20, 5, 0, 0, 0, 0], 2)})
        self.assertEqual(m.xmm[2], pack([7, 15, 0, 0, 23, 31, 0, 0], 2))

    def test_phsubw_wraps_on_borrow(self):
        m = run(x86_115, PHSUB, {1: pack([0, 0, 0, 0, 0, 0, 0, 0], 2),
                                 2: pack([1, 2, 0, 0, 0, 0, 0, 0], 2)})
        self.assertEqual(m.xmm[2], pack([0xFFFF, 0, 0, 0, 0, 0, 0, 0], 2))

    def test_phsubd_subtracts_adjacent_dwords(self):
        m = run(x86_115, PHSUBD, {1: pack([30, 40, 0, 0], 4),
                                  2: pack([10, 20, 0, 0], 4)})
        self.assertEqual(m.xmm[2], pack([-10, 0, -10, 0], 4))

    def test_phsubsw_saturates_negative_and_positive(self):
        # 0x8000 - 1 = -32769 saturates to 0x8000; 0x7FFE - 0xFFFF (-1) = 0x7FFF
        m = run(x86_115, PHSUBSW, {1: pack([0x7FFE, 0xFFFF, 0, 0, 0, 0, 0, 0], 2),
                                   2: pack([0x8000, 1, 0, 0, 0, 0, 0, 0], 2)})
        self.assertEqual(m.xmm[2], pack([0x8000, 0, 0, 0, 0x7FFF, 0, 0, 0], 2))


if __name__ == "__main__":
    unittest.main()
