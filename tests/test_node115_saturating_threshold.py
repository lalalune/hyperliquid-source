"""Model boundary and refusal controls for the node #115 saturating threshold."""
import random
import unittest

from tools import node115_saturating_threshold as bind

M64 = (1 << 64) - 1


def reference(first, second, tick, base, cutoff):
    def signed32(x):
        x &= 0xFFFFFFFF
        return x - (1 << 32) if x >> 31 else x

    left = (signed32(first[0]), first[1] & 0xFFFFFFFF, first[2] & 0xFFFFFFFF)
    right = (signed32(second[0]), second[1] & 0xFFFFFFFF, second[2] & 0xFFFFFFFF)
    tick, base, cutoff = tick & M64, base & M64, cutoff & M64
    if left >= right and tick >= cutoff:
        return 2
    return int(tick >= min(base + 5000, M64))


class SaturatingThresholdModelTests(unittest.TestCase):
    def test_boundary_vectors(self):
        # Equal tuples at the cutoff take the 2 arm.
        self.assertEqual(bind.model((5, 1, 2), (5, 1, 2), 10, 0, 5), 2)
        self.assertEqual(bind.model((5, 1, 2), (5, 1, 2), 4, 0, 5), 0)
        # Field 0 compares signed: 0x80000000 is below 0.
        self.assertEqual(bind.model((0x80000000, 9, 9), (0, 0, 0), 10, 0, 5), 0)
        self.assertEqual(bind.model((0xFFFFFFFF, 0, 0), (0x80000000, 0, 0), 10, 0, 5), 2)
        # Later fields compare unsigned and break ties lexicographically.
        self.assertEqual(bind.model((5, 0xFFFFFFFF, 0), (5, 0, 0xFFFFFFFF), 10, 0, 5), 2)
        self.assertEqual(bind.model((5, 1, 0), (5, 1, 1), 10, 0, 5), 0)
        # The fallback threshold saturates at 2**64 - 1.
        self.assertEqual(bind.model((0, 0, 0), (1, 0, 0), M64 - 5000, M64 - 5000, M64), 0)
        self.assertEqual(bind.model((0, 0, 0), (1, 0, 0), M64, M64 - 5000, M64), 1)
        self.assertEqual(bind.model((0, 0, 0), (1, 0, 0), 4999, 0, M64), 0)
        self.assertEqual(bind.model((0, 0, 0), (1, 0, 0), 5000, 0, M64), 1)
        # Words are raw bit patterns read at native width.
        self.assertEqual(bind.model((-1, 0, 0), (0, 0, 0), 10, 0, 5), 0)
        self.assertEqual(bind.model((1 << 32, 0, 0), (0, 0, 0), 10, 0, 5), 2)

    def test_model_against_reference(self):
        rng = random.Random(115)
        edges32 = (0, 1, (1 << 31) - 1, 1 << 31, (1 << 32) - 1)
        edges64 = (0, 4999, 5000, M64 - 5000, M64)
        for f0 in edges32:
            for s0 in edges32:
                for tick in edges64:
                    for base in edges64:
                        first = (f0, 7, 9)
                        second = (s0, 7, 9)
                        self.assertEqual(bind.model(first, second, tick, base, 3),
                                         reference(first, second, tick, base, 3))
        for _ in range(2000):
            first = tuple(rng.getrandbits(32) for _ in range(3))
            second = tuple(rng.getrandbits(32) for _ in range(3))
            tick, base, cutoff = (rng.getrandbits(64) for _ in range(3))
            self.assertEqual(bind.model(first, second, tick, base, cutoff),
                             reference(first, second, tick, base, cutoff))

    def test_malformed_tuple_shapes_refused(self):
        good = (5, 1, 2)
        # A fourth field is never read natively; it must not be
        # silently dropped while the relation is credited.
        for bad in ((5, 1, 2, 999), (5, 1), (), None, 5, b'\x05\x01\x02',
                    {0: 5, 1: 1, 2: 2}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bind.model(bad, good, 10, 0, 5)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bind.model(good, bad, 10, 0, 5)
        with self.assertRaises(ValueError):
            bind.model((True, 1, 2), good, 10, 0, 5)
        # Lists of exactly three fields stay accepted.
        self.assertEqual(bind.model([5, 1, 2], [5, 1, 2], 10, 0, 5), 2)


if __name__ == '__main__':
    unittest.main()
