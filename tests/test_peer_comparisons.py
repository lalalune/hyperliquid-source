"""Owned-body census must not silently drop a duplicate interval owner."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from peer_comparisons import owned_bodies


def window(wid, start, end, **extra):
    row = {"id": wid, "start": start, "end": end, "target": "node115"}
    row.update(extra)
    return row


class OwnedBodiesTests(unittest.TestCase):
    def test_distinct_intervals_are_kept(self):
        registry = {"windows": [window("wave-a", 0x1000, 0x1100),
                                window("wave-b", 0x2000, 0x2100)]}
        owned = owned_bodies(Path("."), "wave-", registry)
        self.assertEqual(sorted(owned), [(0x1000, 0x1100), (0x2000, 0x2100)])

    def test_duplicate_interval_is_rejected_not_overwritten(self):
        registry = {"windows": [window("wave-a", 0x1000, 0x1100),
                                window("wave-b", 0x1000, 0x1100)]}
        with self.assertRaisesRegex(ValueError, "duplicate owned window interval"):
            owned_bodies(Path("."), "wave-", registry)

    def test_extent_mismatch_duplicate_stays_excluded(self):
        registry = {"windows": [
            window("wave-a", 0x1000, 0x1100),
            window("wave-b", 0x1000, 0x1100, comparison_mode="extent-mismatch"),
        ]}
        owned = owned_bodies(Path("."), "wave-", registry)
        self.assertEqual(list(owned.values())[0]["id"], "wave-a")

    def test_bool_start_is_not_an_exact_int(self):
        registry = {"windows": [window("wave-a", True, 0x1100)]}
        with self.assertRaisesRegex(ValueError, "exact ints"):
            owned_bodies(Path("."), "wave-", registry)


if __name__ == "__main__":
    unittest.main()
