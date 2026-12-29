"""net_new must list the packet's unregistered rows, not just count them."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import peer_comparisons as pc


def accounting(net_new):
    return {"packets": [{"work_item": "RE-006-example", "rows": [
        {"start": "0x1000", "end": "0x1010", "registered_exact": []},
        {"start": "0x2000", "end": "0x2010", "registered_exact": []},
        {"start": "0x3000", "end": "0x3010", "registered_exact": ["owner"]},
    ], "net_new": net_new, "net_new_windows": 2}]}


class NetNewRangesTests(unittest.TestCase):
    def test_exact_unregistered_ranges_pass(self):
        rows = pc.validate_overlap(
            accounting(["0x2000..0x2010", "0x1000..0x1010"]))
        self.assertEqual(len(rows), 3)

    def test_range_never_compared_refused(self):
        # Same count as the unregistered rows, but one listed range
        # is not a row this packet compared at all.
        with self.assertRaisesRegex(ValueError, "net_new ranges are not"):
            pc.validate_overlap(
                accounting(["0x1000..0x1010", "0x9999..0x99a9"]))

    def test_repeated_range_omitting_another_refused(self):
        with self.assertRaisesRegex(ValueError, "net_new ranges are not"):
            pc.validate_overlap(
                accounting(["0x1000..0x1010", "0x1000..0x1010"]))

    def test_registered_range_listed_as_net_new_refused(self):
        with self.assertRaisesRegex(ValueError, "net_new ranges are not"):
            pc.validate_overlap(
                accounting(["0x1000..0x1010", "0x3000..0x3010"]))


if __name__ == "__main__":
    unittest.main()
