import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import math
import snapshot_consumer_8360_115 as m


class _F(float):
    pass


class ExactDoubleOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, False, _F(1.5), "1.5", None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.format_pct(value)

    def test_well_formed_preserved(self):
        self.assertEqual(m.format_pct(1.5), "1.500000")
        self.assertEqual(m.format_pct(2), "2.000000")
        self.assertEqual(m.format_pct(math.inf), "inf")


if __name__ == "__main__":
    unittest.main()
