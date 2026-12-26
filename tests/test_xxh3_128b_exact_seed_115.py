"""XXH3 128-bit helpers must refuse non-exact seed spellings (#115).

len_129to240_128b (0x61d80a0, seed in r8) and hashLong_128b_withSeed
(0x61d9bc0) masked the seed with ``seed &= M64``, so True hashed as
seed 1, an int subclass whose __and__ returns 999 hashed as seed 999,
and 1.0 crashed raw with TypeError. The 64-bit sibling
xxh3_hashlong_64b115 already refuses these via _exact_seed; the
128-bit helpers now do the same. Exact ints still wrap at 64 bits.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import xxh3_hashlong_128b115 as hashlong
import xxh3_len_129to240_128b115 as len129


class LyingSeed(int):
    def __and__(self, other):
        return 999


class ExactSeedTest(unittest.TestCase):
    def test_len_129to240_refuses_non_exact_seed(self):
        data = bytes(range(200))
        for seed in (True, LyingSeed(5), 1.0, "1", None):
            with self.assertRaises(ValueError):
                len129.xxh3_len_129to240(data, seed)

    def test_hashlong_refuses_non_exact_seed(self):
        data = bytes(range(256)) * 2
        for seed in (True, LyingSeed(5), 1.0, "1", None):
            with self.assertRaises(ValueError):
                hashlong.hashlong_128b_with_seed(data, seed)

    def test_exact_seed_unchanged_and_wraps(self):
        data = bytes(range(200))
        self.assertEqual(len129.xxh3_len_129to240(data, 5),
                         len129.xxh3_len_129to240(data, 5 + (1 << 64)))
        self.assertEqual(len129.xxh3_len_129to240(data, -1),
                         len129.xxh3_len_129to240(data, (1 << 64) - 1))
        data2 = bytes(range(256)) * 2
        self.assertEqual(hashlong.hashlong_128b_with_seed(data2, 0),
                         hashlong.hashlong_128b_default(data2))
        self.assertEqual(hashlong.hashlong_128b_with_seed(data2, 7),
                         hashlong.ref_hashlong_128b_with_seed(data2, 7))


if __name__ == "__main__":
    unittest.main()
