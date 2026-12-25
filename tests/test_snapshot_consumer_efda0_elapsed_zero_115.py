#!/usr/bin/env python3
"""Regression: elapsed_ns prev >= last returns 0, not last.

The 0x5eee580 helper is shared with the sibling consumer
(tools/snapshot_consumer_8360_115.py), which pins
`mov $0x0,%edx; cmovae %rdx,%rax` -- the prev >= last arm
returns the just-zeroed rdx.  A snapshot whose prev_value
equals last_value (no progress between collections) must
render last_secs 0, not last_value / 1e6.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import snapshot_consumer_efda0_115 as subject


def _snapshot(**over):
    snap = {
        "name": "test@0x1234#56",
        "capacity": 1048576,
        "usage": 524288,
        "table_size": 7,
        "occupancy": 3,
        "sequence": 5,
        "no_progress": 2,
        "prev_value": 1500000000,
        "last_value": 1500000000,
        "counts": [0] * 14,
        "values": [0] * 14,
    }
    snap.update(over)
    return snap


class ElapsedZeroTests(unittest.TestCase):
    def test_prev_equal_last_is_zero(self):
        self.assertEqual(subject.elapsed_ns(1500000000, 1500000000), 0)

    def test_prev_after_last_is_zero(self):
        self.assertEqual(subject.elapsed_ns(1000000000, 1500000000), 0)

    def test_prev_before_last_unchanged(self):
        self.assertEqual(subject.elapsed_ns(1500000000, 1000000000),
                         500000000)

    def test_render_last_secs_zero_when_no_progress(self):
        out = subject.render_snapshot(
            _snapshot(), [{"slot": 1, "value": 1500000000}])
        self.assertIn("last_secs: 0 ", out)


if __name__ == "__main__":
    unittest.main()
