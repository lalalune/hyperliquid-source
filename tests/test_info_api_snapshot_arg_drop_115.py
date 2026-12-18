"""Snapshot argument destructor ownership and preservation of failed comparisons."""
import json
from pathlib import Path

from info_api_drop_checks import check_failed_candidate, check_owner
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-snapshot-arg-drop-115"


class SnapshotArgumentDrop(unittest.TestCase):
    def test_controls(self):
        log = subprocess.check_output([sys.executable, PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 1 FDE, 69 B", log)
        self.assertEqual(log.count("rejected "), 8)

    def test_census_candidates_preserved(self):
        row, = json.loads((PACKET / "records.json").read_bytes())["records"]
        check_failed_candidate(self, row, "RE-002-i3929-harness-same-extent-wave2", 330)
        check_owner(self, PACKET, row, "node115-info-api-i3921-drop-29ec020",
                    "RE-015-node115-info-api-service-future-drops", 705, 5)
