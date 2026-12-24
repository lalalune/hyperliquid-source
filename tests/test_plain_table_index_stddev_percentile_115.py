"""Histogram stddev and percentile convert u64 counters to double like #115.

- research/work-items/RE-001-histogram-stats-family-115/stddev.txt
  (0x606b5d0): count (+0x10), sum (+0x18), and sum_of_squares (+0x20)
  each convert to IEEE-754 double (cvtsi2sd) before mulsd/subsd/divsd.
  Squaring self.sum as an exact Python int produces a spurious nonzero
  stddev when count == sum == sum_of_squares == 2**53 + 3.
- research/work-items/RE-001-histogram-stats-family-115/percentile.txt
  (0x606b260): the bucket loop converts running to double before comisd
  against threshold. Exact int >= float comparison falls through to max
  when count = 2**53 + 3 rounds upward in double.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import plain_table_index_115 as mod


class PlainTableIndexStddevPercentileDoubleTest(unittest.TestCase):
    def test_stddev_converts_sum_to_double_before_squaring(self):
        # 2**53 + 3 rounds up to 2**53 + 4 in double, so in #115
        # float(count)*float(sum_sq) - float(sum)*float(sum) == 0.0.
        # Exact int squaring gave (2**53+3)**2 < (2**53+4)**2 and returned
        # a spurious nonzero stddev (~1.49e-8).
        n = (1 << 53) + 3
        h = mod.Histogram([1, 2, 3, 100])
        h.count = n
        h.sum = n
        h.sum_of_squares = n
        self.assertEqual(h.stddev(), 0.0)

    def test_percentile_compares_running_as_double(self):
        n = (1 << 53) + 3
        h = mod.Histogram([1, 2, 3, 100])
        h.buckets[0] = n
        h.count = n
        h.min = 0
        h.max = 100
        h.sum = n
        h.sum_of_squares = n
        self.assertEqual(h.percentile(100.0), 1.0)


if __name__ == "__main__":
    unittest.main()
