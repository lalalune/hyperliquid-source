"""Aliased out-slot guards for the probe-lookup model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import probe_lookup_115 as subject


def member_scan(out_max, out_string):
    return subject.scan(True, {"member": 1}, 0, 16, 0, out_max,
                        out_string, ["p0", "p1", "pair"], 100, 116, 9,
                        None, 0, 0, None, None, None,
                        lambda: (0, 0), 0)


class AliasedOutTests(unittest.TestCase):
    def test_same_list_for_max_and_string_refused_before_store(self):
        out = [5]
        with self.assertRaisesRegex(ValueError, "distinct slots"):
            member_scan(out, out)
        self.assertEqual(out, [5])

    def test_distinct_slots_still_replace_both(self):
        out_max, out_string = [5], ["old"]
        res = member_scan(out_max, out_string)
        self.assertEqual(out_max, [9])
        self.assertEqual(out_string, ["pair"])
        self.assertIn("string_replaced", res.events)


if __name__ == "__main__":
    unittest.main()
