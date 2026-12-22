import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracker_lookup_watermark_115 as m


class _I(int):
    pass


class KeyForOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for rel, j in (("bogus", 0), ("", 0), (None, 0),
                       ("<", -1), ("<", 32), ("<", True),
                       ("<", _I(1)), ("<", "1"), ("=", -1)):
            with self.assertRaises(
                    ValueError, msg=repr((rel, j))):
                m.key_for(rel, j)

    def test_well_formed_preserved(self):
        self.assertEqual(m.key_for("=", 0), m.HASH)
        self.assertLess(m.key_for("<", 0), m.HASH)
        self.assertGreater(m.key_for(">", 31), m.HASH)
        self.assertEqual(len(m.key_for("<", 31)), 32)


if __name__ == "__main__":
    unittest.main()
