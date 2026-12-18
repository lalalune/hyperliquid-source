"""Both query drops have equal-length Rust controls with different row sizes."""
import json
from pathlib import Path

from info_api_drop_checks import check_owner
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
        spot, auction = json.loads((PACKET / "records.json").read_bytes())["records"]
        check_owner(self, PACKET, spot, spot["id"], PACKET.name, 0, 0)
        check_owner(self, PACKET, auction, "node115-rust-core-drop-glue-29e7c40",
                    "RE-002-node115-rust-core-drop-glue", 2270, 16, core=True)
