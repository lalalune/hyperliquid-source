"""HistogramImpl stddev squares the double-converted sum.

research/work-items/RE-001-plain-table-index-115/stddev.txt
(0x606b5d0): count (+0x10), sum (+0x18) and sum of squares
(+0x20) each convert to double, then mulsd count*sumsq
(0x606b61e), sum*sum (0x606b622) and count*count (0x606b626),
subsd (0x606b62a), divsd (0x606b632), and a negative quotient
returns 0.0 (0x606b636/0x606b63a). Squaring the exact integer
sum and converting the square rounds differently once sum
exceeds 2**53, and the numerator cancellation amplifies it.
The sibling models already square the converted double.
"""
import math
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from plain_table_index_115 import Histogram  # noqa: E402


def _bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Stddev(unittest.TestCase):
    def test_large_sum_squares_converted_double(self):
        histogram = Histogram([100])
        histogram.count = 1 << 50
        histogram.sum = 96827391988465667  # 86 * count + 3
        histogram.sum_of_squares = 8329407510821732868
        self.assertEqual(_bits(histogram.stddev()), 0x3FF6A09E667F4175)

    def test_empty_and_small_samples(self):
        self.assertEqual(Histogram([100]).stddev(), 0.0)
        histogram = Histogram([100])
        for value in (30, 39, 34):
            histogram.record(value)
        # n = 3, sum = 103, sumsq = 3577: 3*3577 - 103*103 = 122.
        self.assertEqual(histogram.stddev(), math.sqrt(122.0 / 9.0))

    def test_negative_variance_is_zero(self):
        histogram = Histogram([100])
        for _ in range(2):
            histogram.record(1 << 32)
        self.assertEqual(histogram.sum_of_squares, 0)
        self.assertEqual(histogram.stddev(), 0.0)


if __name__ == "__main__":
    unittest.main()
