"""HistogramImpl average converts sum and count to double before dividing.

research/work-items/RE-001-histogram-stats-family-115/average.txt
(0x606b540): count at +0x10 is tested for zero, sum at +0x18 and
count each convert to double (0x606b55e/0x606b56c, with the
>=2^63 fixup), then divsd at 0x606b571. Exact int/int division
rounds the rational instead and can land 1 ulp away. The sibling
models (histogram_stats_115, statisticsimpl_vtable_115,
statistics_shard_record_115, chain_histogram_snapshot_115) already
convert first; this model's stddev() does too.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from plain_table_index_115 import Histogram  # noqa: E402


def _bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Average(unittest.TestCase):
    def test_large_qwords_convert_before_dividing(self):
        histogram = Histogram([100])
        histogram.sum = 14151560559444937093
        histogram.count = 12835850853227824550
        self.assertEqual(_bits(histogram.average()), 0x3FF1A3D9E6100930)

    def test_empty_and_small_samples(self):
        self.assertEqual(Histogram([100]).average(), 0.0)
        histogram = Histogram([100])
        for value in (30, 39, 34):
            histogram.record(value)
        self.assertEqual(histogram.average(), 103.0 / 3.0)


if __name__ == "__main__":
    unittest.main()
