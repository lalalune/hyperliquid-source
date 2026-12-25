"""Metric 9 (WnewGB) of the node #115 metric insert 0x5ef1630 is signed.

outer_insert.txt computes L+0x28 - L+0x18 (0x5ef184b: sub %r15,%r13)
and converts it with a bare cvtsi2sd (0x5ef1875). Unlike the other u64
metrics there is no sign test and no high-bit fixup, so a level that
wrote less than it read from the output level reports a negative size.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from compaction_consumer_a010_115 import (
    emit_compaction_stats,
    fill_outer,
    metric_values,
    zero_level,
)

GIB = 1 << 30


def _level(written, read_output_level):
    level = zero_level()
    level.update(f00=1000000, f18=read_output_level, f28=written)
    return level


def _wnew(written, read_output_level):
    level = _level(written, read_output_level)
    return metric_values(level, 1, 0, 0.0, 0.0, 0.0)[9]


class WnewSignedTest(unittest.TestCase):
    def test_write_smaller_than_output_level_read_is_negative(self):
        self.assertEqual(_wnew(1 * GIB, 3 * GIB), -2.0)
        self.assertEqual(_wnew(0, 1), -(2.0 ** -30))

    def test_non_negative_difference_is_unchanged(self):
        self.assertEqual(_wnew(3 * GIB, 1 * GIB), 2.0)
        self.assertEqual(_wnew(GIB, GIB), 0.0)

    def test_emitted_level_and_sum_strings(self):
        outer = fill_outer([_level(1 * GIB, 3 * GIB)],
                           [(1, 0, 0.0, 0.0)], 0, 0)
        out = emit_compaction_stats(outer)
        self.assertEqual(out["compaction.L0.WnewGB"], "-2.000000")
        self.assertEqual(out["compaction.Sum.WnewGB"], "-2.000000")
        # The neighbouring metrics keep the unsigned conversion.
        self.assertEqual(out["compaction.L0.WriteGB"], "1.000000")
        self.assertEqual(out["compaction.L0.Rnp1GB"], "3.000000")


if __name__ == "__main__":
    unittest.main()
