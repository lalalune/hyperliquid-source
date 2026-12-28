"""SSSE3 horizontal add/subtract in the shared x86 interpreter (#115).

The 0F 38 map in ``tools/x86_115.py`` decoded only CRC32/MOVBE (and
PTEST), so the SSSE3 horizontal forms PHADDW/PHADDD/PHADDSW and
PHSUBW/PHSUBD/PHSUBSW (66 0F 38 01/02/03/05/06/07) were undecodable.
Each adds or subtracts adjacent signed lanes of the destination and
then of the source; the SW forms saturate to a signed word.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def pack(lanes, size):
    return sum((lane & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, lane in enumerate(lanes))


def step(raw, dest, source, size):
    machine = x86_115.Machine(None)
    machine.xmm[0] = pack(dest, size)
    machine.xmm[1] = pack(source, size)
    machine.step(x86_115.decode(window(raw), 0))
    return [(machine.xmm[0] >> (8 * size * index)) & ((1 << (8 * size)) - 1)
            for index in range(16 // size)]


class PhaddTests(unittest.TestCase):
    def test_phaddw_adds_adjacent_words(self):
        # 66 0f 38 01 c1: phaddw xmm0, xmm1
        result = step([0x66, 0x0F, 0x38, 0x01, 0xC1],
                      [1, 2, 3, 4, 5, 6, 7, 8],
                      [10, 20, 30, 40, 50, 60, 70, 80], 2)
        self.assertEqual(result, [3, 7, 11, 15, 30, 70, 110, 150])

    def test_phsubw_subtracts_adjacent_words(self):
        # 66 0f 38 05 c1: phsubw xmm0, xmm1
        result = step([0x66, 0x0F, 0x38, 0x05, 0xC1],
                      [1, 2, 3, 4, 5, 6, 7, 8],
                      [10, 20, 30, 40, 50, 60, 70, 80], 2)
        self.assertEqual([lane - 65536 if lane & 0x8000 else lane
                          for lane in result],
                         [-1, -1, -1, -1, -10, -10, -10, -10])

    def test_phaddd_adds_adjacent_dwords(self):
        # 66 0f 38 02 c1: phaddd xmm0, xmm1
        result = step([0x66, 0x0F, 0x38, 0x02, 0xC1],
                      [100, -1, 7, 8], [1000, 2000, -3000, 4000], 4)
        self.assertEqual(result, [99, 15, 3000, 1000])

    def test_phaddsw_saturates(self):
        # 66 0f 38 03 c1: phaddsw xmm0, xmm1
        result = step([0x66, 0x0F, 0x38, 0x03, 0xC1],
                      [30000, 30000, -30000, -30000, 1, 2, 3, 4],
                      [0, 0, 0, 0, 0, 0, 0, 0], 2)
        self.assertEqual(result[:4], [32767, 0x8000, 3, 7])


if __name__ == "__main__":
    unittest.main()
