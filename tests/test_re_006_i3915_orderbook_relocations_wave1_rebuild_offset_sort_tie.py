import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-relocations-wave1/rebuild.py'
MARKER = 'key=lambda x: (x["offset"], x["kind"], x["addend"], str(x["symbol"]))'
ABSENT = 'key=lambda x: x["offset"]'
class ValueSortTieTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_value_tie_positive_control(self):
        # Positive control: entries tying on the sort value keep input
        # order under a value-only key, but order identically under
        # (value, identity) either way round.
        a = [("zeta", 5), ("alpha", 5), ("mid", 1)]
        b = list(reversed(a))
        self.assertNotEqual(sorted(a, key=lambda kv: kv[1]),
                            sorted(b, key=lambda kv: kv[1]))
        key = lambda kv: (kv[1], kv[0])
        self.assertEqual(sorted(a, key=key), sorted(b, key=key))
        self.assertEqual([n for n, _ in sorted(a, key=key)],
                         ["mid", "alpha", "zeta"])
if __name__ == "__main__":
    unittest.main()
