"""HistogramImpl percentile compares (double)cumulative against threshold.

research/work-items/RE-001-histogram-stats-family-115/percentile.txt
(0x606b260): the bucket walk converts the running u64 total to double
(0x606b2a4 / 0x606b2ee) before comisd against threshold
(0x606b2a9 / 0x606b2f7). Comparing the exact Python int seen against
the float rank disagrees whenever count rounds up to double (for
example count = 2**53 + 3, where float(count) = 2**53 + 4 > count),
causing p100 to skip the matching bucket and fall through to max.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import chain_histogram_snapshot_115 as mod


class ChainHistogramPercentileDoubleTest(unittest.TestCase):
    def test_percentile_compares_cumulative_as_double(self):
        # 2**53 + 3 rounds up to 2**53 + 4 in IEEE-754 double.
        # Exact int comparison (seen >= rank) evaluates 2**53+3 >= 2**53+4
        # as False and falls through to self.max (100.0); the binary
        # compares float(seen) >= rank (True) and interpolates bucket 0.
        n = (1 << 53) + 3
        h = mod.Histogram()
        h.buckets[0] = n
        h.count = n
        h.min = 0
        h.max = 100
        h.sum = n
        h.sum_sq = n

        self.assertEqual(h.percentile(100.0), float(mod.BOUNDARIES[0]))

    def test_percentile_mid_bucket_with_rounding_up_count(self):
        # Cumulative reaching n = (1 << 53) + 3 in bucket 1 must stop at
        # bucket 1 instead of falling through to max.
        n = (1 << 53) + 3
        h = mod.Histogram()
        h.buckets[0] = 3
        h.buckets[1] = n - 3
        h.count = n
        h.min = 0
        h.max = 500
        h.sum = n
        h.sum_sq = n

        got = h.percentile(100.0)
        lo = float(mod.BOUNDARIES[0])
        hi = float(mod.BOUNDARIES[1])
        rank = (100.0 / 100.0) * float(n)
        expected = lo + ((rank - 3.0) / float(n - 3)) * float(mod.BOUNDARIES[1] - mod.BOUNDARIES[0])
        self.assertEqual(got, expected)
        self.assertLess(got, 500.0)


if __name__ == "__main__":
    unittest.main()
