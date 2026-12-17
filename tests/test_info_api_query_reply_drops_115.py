"""Both query drops have equal-length Rust controls with different row sizes."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-query-reply-drops-115"


class QueryDrops(unittest.TestCase):
    def test_comparison(self):
        log = subprocess.check_output([sys.executable, PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 2 FDEs, 314 bytes, 6 allocator relocations, 5 cleanup calls", log)
        self.assertEqual(log.count("rejected "), 12)

    def test_control_differences(self):
        records = json.loads((PACKET / "records.json").read_bytes())["records"]
        self.assertEqual({row["method"]: row["control"]["comparison"]["non_relocation_difference_offsets"]
                          for row in records}, {"spotMeta": [51, 80, 83, 87, 88, 89],
                                                "gossipPriorityAuctionStatus": [21]})

    def test_registered_source(self):
        windows = json.loads((ROOT / "research/byte-windows/fp-info-api.json").read_bytes())["windows"]
        for i, row in enumerate(json.loads((PACKET / "records.json").read_bytes())["records"]):
            window, = [w for w in windows if row["start"] < w["end"] and w["start"] < row["end"]]
            self.assertEqual(window["id"], row["id"])
            self.assertEqual(window["source"]["offset"], row["source_offset"])
            self.assertEqual(window["source"]["body_sha256"], row["source_body_sha256"])
            self.assertEqual(window["relocations"]["pointer"], ["records", i, "relocations"])
