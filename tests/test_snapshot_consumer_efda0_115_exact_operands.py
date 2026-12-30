import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import math
import snapshot_consumer_efda0_115 as m


class _F(float):
    pass


class _D(dict):
    pass


def _snapshot(**over):
    snap = {"name": "x", "capacity": 0, "usage": 0, "table_size": 0,
            "occupancy": 0, "sequence": 0, "no_progress": 0,
            "prev_value": 0, "last_value": 0,
            "counts": [0] * 14, "values": [0] * 14}
    snap.update(over)
    return snap


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _F(1.5), "1.5", None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.format_g6(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.fdiv(value, 1.0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.fdiv(1.0, value)
        with self.assertRaises(ValueError):
            m.walk_chain("x")
        with self.assertRaises(ValueError):
            m.walk_chain([_D(slot=1, value=7)])
        with self.assertRaises(ValueError):
            m.walk_chain([{"slot": True, "value": 7}])
        with self.assertRaises(ValueError):
            m.walk_chain([{"slot": 1}])
        with self.assertRaises(ValueError):
            m.render_snapshot(_snapshot(name=True),
                              [{"slot": 1, "value": 0}])
        with self.assertRaises(ValueError):
            m.render_snapshot(_snapshot(counts={i: 0 for i in range(14)}),
                              [{"slot": 1, "value": 0}])

    def test_well_formed_preserved(self):
        self.assertEqual(m.format_g6(1.5), "1.5")
        self.assertEqual(m.format_g6(2), "2")
        self.assertEqual(m.fdiv(1.0, 0.0), math.inf)
        self.assertEqual(m.fdiv(6.0, 3.0), 2.0)
        self.assertTrue(math.isnan(m.fdiv(0.0, 0.0)))
        self.assertEqual(m.walk_chain([{"slot": 1, "value": 7}]), 7)
        out = m.render_snapshot(_snapshot(), [{"slot": 1, "value": 0}])
        self.assertIn("Block cache x", out)


if __name__ == "__main__":
    unittest.main()
