"""HistogramImpl percentile compares the double-converted total.

research/work-items/RE-001-histogram-stats-family-115/percentile.txt
(0x606b260): the threshold is count converted to double times
pct/100 (0x606b278/0x606b28b/0x606b293), and each running bucket
total converts to double (cvtsi2sd 0x606b2a4, with the >=2**63
fixup at 0x606b2da..0x606b2f3) before comisd against the
threshold (0x606b2a9 / 0x606b2f7, jae to the interpolation at
0x606b2fd). Comparing the exact integer cumulative against the
double rank instead stops one bucket late when the cumulative
exceeds 2**53 and its double rounding crosses the threshold.
The sibling models already convert the cumulative first.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from chain_histogram_snapshot_115 import BOUNDARIES, Histogram  # noqa: E402


def _bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Percentile(unittest.TestCase):
    def test_large_cumulative_converts_before_compare(self):
        histogram = Histogram()
        # Buckets 60/61/62 hold the whole count, so p100's rank is
        # float(count). The cumulative through bucket 61 is
        # 4620693217682131457, below the rank as an exact integer,
        # but its double conversion is the rank itself, so the
        # native walk stops in bucket 61 and interpolates past its
        # upper boundary instead of landing on it from bucket 62.
        histogram.buckets[60] = (1 << 62) + 2560
        histogram.buckets[61] = (1 << 53) + 1
        histogram.buckets[62] = 511
        histogram.count = 4620693217682131968
        histogram.min = 0
        histogram.max = 10 ** 12
        self.assertEqual(BOUNDARIES[60], 49000000000)
        self.assertEqual(BOUNDARIES[61], 73000000000)
        self.assertEqual(_bits(histogram.percentile(100.0)),
                         0x4230FF239A0000B3)

    def test_empty_and_small_samples(self):
        self.assertEqual(Histogram().percentile(50.0), 0.0)
        histogram = Histogram()
        histogram.record(100)
        self.assertEqual(histogram.percentile(50.0), 100.0)
        self.assertEqual(histogram.percentile(100.0), 100.0)


if __name__ == "__main__":
    unittest.main()
