"""HistogramImpl stddev evaluates (n*sumsq - sum*sum) / (n*n) in doubles.

research/work-items/RE-001-histogram-stats-family-115/stddev.txt
(0x606b5d0; the same excerpt is in RE-001-plain-table-index-115), with
xmm0 = count, xmm1 = sum of squares and xmm2 = sum:

    606b61e: mulsd %xmm0,%xmm1
    606b622: mulsd %xmm2,%xmm2
    606b626: mulsd %xmm0,%xmm0
    606b62a: subsd %xmm2,%xmm1
    606b632: divsd %xmm0,%xmm1
    606b636: comisd %xmm1,%xmm2
    606b63a: ja 606b644
    606b640: sqrtsd %xmm2,%xmm2

Dividing by the count before subtracting rounds differently, and can
cancel the whole variance.
"""
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from statistics_shard_record_115 import Histogram  # noqa: E402


def _recorded(values):
    histogram = Histogram()
    for value in values:
        histogram.record(value)
    return histogram


class Stddev(unittest.TestCase):
    def test_variance_does_not_cancel(self):
        # Doubles near 2.7e16 are 4 apart: n*sumsq - sum*sum is 16 and
        # the result sqrt(16/9). sumsq/n - (sum/n)**2 gives 0.
        histogram = _recorded((94906267, 94906267, 94906265))
        self.assertEqual(histogram.stddev(), math.sqrt(16.0 / 9.0))

    def test_small_samples_match_to_the_last_bit(self):
        # n = 3, sum = 103, sumsq = 3577: 3*3577 - 103*103 = 122.
        histogram = _recorded((30, 39, 34))
        self.assertEqual(histogram.stddev(), math.sqrt(122.0 / 9.0))

    def test_negative_variance_is_zero(self):
        # 0x606b636/0x606b63a: a wrapped sum of squares can make the
        # numerator negative; the result is then 0.0.
        histogram = _recorded((1 << 32, 1 << 32))
        self.assertEqual(histogram.sum_sq, 0)
        self.assertEqual(histogram.stddev(), 0.0)

    def test_empty_and_constant_samples_are_zero(self):
        self.assertEqual(Histogram().stddev(), 0.0)
        self.assertEqual(_recorded((7, 7, 7)).stddev(), 0.0)


if __name__ == "__main__":
    unittest.main()
