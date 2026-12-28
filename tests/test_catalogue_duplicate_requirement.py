"""Tests for tools/catalogue.py supported_milestones requirement identity."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from catalogue import supported_milestones

PROGRESS = {"gates": {"mapped": 1, "built": 1, "behavior": 1, "identity": 1},
            "components": {}}


class SupportedMilestonesTests(unittest.TestCase):
    def test_single_approved_requirement_counts_once(self):
        self.assertEqual(
            supported_milestones(PROGRESS, [{"id": "RR-02", "status": "approved"}]),
            (1, 2, 1, 1))

    def test_duplicate_requirement_id_refused(self):
        # The same approved row listed twice used to count as two
        # milestones and two delivery requirements.
        dup = [{"id": "RR-02", "status": "approved"},
               {"id": "RR-02", "status": "approved"}]
        with self.assertRaisesRegex(ValueError, "Duplicate delivery requirement"):
            supported_milestones(PROGRESS, dup)

    def test_conflicting_duplicate_requirement_refused(self):
        dup = [{"id": "RR-08", "status": "approved"},
               {"id": "RR-08", "status": "pending"},
               {"id": "RR-09", "status": "approved"}]
        with self.assertRaisesRegex(ValueError, "Duplicate delivery requirement"):
            supported_milestones(PROGRESS, dup)


if __name__ == "__main__":
    unittest.main()
