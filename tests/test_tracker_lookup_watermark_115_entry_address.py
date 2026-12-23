import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracker_lookup_watermark_115 as m


class _I(int):
    pass


class EntryAddress(unittest.TestCase):
    def test_malformed_refused(self):
        for case in ({"form": "bogus", "ridx": 0, "head": 0, "cap": 4},
                     {"form": "map", "sidx": True},
                     {"form": "map", "sidx": -1},
                     {"form": "map", "sidx": 1.0},
                     {"form": "map"},
                     {"form": "ring", "ridx": 0, "head": 0, "cap": 0},
                     {"form": "ring", "ridx": -1, "head": 0, "cap": 4},
                     {"form": "ring", "ridx": 0, "head": _I(1), "cap": 4},
                     {"form": "ring", "ridx": 0, "head": 0},
                     [("form", "map")], None):
            with self.assertRaises(ValueError, msg=repr(case)):
                m.entry_address(case)

    def test_well_formed_preserved(self):
        self.assertEqual(m.entry_address({"form": "map", "sidx": 2}),
                         m.MAPNODE + 2 * 72 + 0x60)
        self.assertEqual(
            m.entry_address({"form": "ring", "ridx": 3, "head": 2,
                             "cap": 4}),
            m.RING + 1 * 80 + 8)
        for case in m.tracker_shapes():
            self.assertIsInstance(m.entry_address(case), int)


if __name__ == "__main__":
    unittest.main()
