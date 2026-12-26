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


PHADD = [0x66, 0x0F, 0x38, 0x01, 0xD1]   # phaddw xmm2, xmm1
PHADDD = [0x66, 0x0F, 0x38, 0x02, 0xD1]  # phaddd xmm2, xmm1
PHADDSW = [0x66, 0x0F, 0x38, 0x03, 0xD1]  # phaddsw xmm2, xmm1


class PhaddTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op in ((PHADD, "phaddw"), (PHADDD, "phaddd"), (PHADDSW, "phaddsw")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x01, 0xC1])

    def test_phaddw_adds_adjacent_words_of_dest_then_source(self):
        m = run(x86_115, PHADD, {1: pack([10, 20, 30, 40, 50, 60, 70, 80], 2),
                                 2: pack([1, 2, 3, 4, 5, 6, 7, 8], 2)})
        self.assertEqual(m.xmm[2], pack([3, 7, 11, 15, 30, 70, 110, 150], 2))

    def test_phaddw_wraps_at_16_bits(self):
        m = run(x86_115, PHADD, {1: pack([1, 0, 0, 0, 0, 0, 0, 0], 2),
                                 2: pack([0xFFFF, 1, 0, 0, 0, 0, 0, 0], 2)})
        self.assertEqual(m.xmm[2], pack([0, 0, 0, 0, 1, 0, 0, 0], 2))

    def test_phaddd_adds_adjacent_dwords(self):
        m = run(x86_115, PHADDD, {1: pack([10, 20, 30, 40], 4),
                                  2: pack([1, 2, 3, 4], 4)})
        self.assertEqual(m.xmm[2], pack([3, 7, 30, 70], 4))

    def test_phaddsw_saturates_both_directions(self):
        # 0x7FFF + 1 saturates to 0x7FFF; 0x8000 + 0xFFFF (-1) saturates to 0x8000
        m = run(x86_115, PHADDSW, {1: pack([0x8000, 0x8000, 0x7FFF, 0x7FFF, 0, 0, 0, 0], 2),
                                   2: pack([0x7FFF, 1, 0x8000, 0, 0, 0, 0, 0], 2)})
        self.assertEqual(m.xmm[2], pack([0x7FFF, 0x8000, 0, 0, 0x8000, 0x7FFF, 0, 0], 2))


if __name__ == "__main__":
    unittest.main()
