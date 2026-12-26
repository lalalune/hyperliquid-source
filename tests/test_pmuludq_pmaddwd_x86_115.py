import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)


def run_op(data, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0] = left
    machine.xmm[1] = right
    machine.step(decode(data))
    return machine.xmm[0]


class PackedMultiplyTests(unittest.TestCase):
    """66 0F F4 PMULUDQ and 66 0F F5 PMADDWD were undecodable."""

    def test_pmuludq(self):
        # Low dword of each qword, unsigned; high dwords ignored.
        left = (0xDEADBEEF << 96) | (0x100000001 << 64) | (0xFFFFFFFF << 32) | 0xFFFFFFFF
        right = (3 << 64) | 2
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0xF4, 0xC1]), left, right),
                         (3 << 64) | (0xFFFFFFFF * 2))

    def test_pmaddwd(self):
        def pack(words):
            return sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(words))
        left = pack([2, -3, -32768, -32768, 100, 200, -1, 1])
        right = pack([5, 4, -32768, -32768, 3, -2, -1, -1])
        result = run_op(bytes([0x66, 0x0F, 0xF5, 0xC1]), left, right)
        lanes = [(result >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
        self.assertEqual(lanes, [(2 * 5 + -3 * 4) & 0xFFFFFFFF, 0x80000000,
                                 (100 * 3 + 200 * -2) & 0xFFFFFFFF, 0])


if __name__ == "__main__":
    unittest.main()
