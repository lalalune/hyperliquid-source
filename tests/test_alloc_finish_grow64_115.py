"""RE-002-node115-alloc-finish-grow64: compiled finish_grow for 64-byte elements at node #115 0x144dd50."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-finish-grow64"


class AllocFinishGrow64(unittest.TestCase):
    def test_verify_matches_log(self):
        out = subprocess.check_output([sys.executable, str(PACKET / "build.py")], cwd=ROOT).decode()
        self.assertEqual(out.splitlines(), [
            "VERIFIED finish_grow 0x144dd50 134 B relocation_qualified=True raw_equal_bytes=126",
            "VERIFIED grow_one 0x144dcf0 88 B relocation_qualified=True raw_equal_bytes=83",
        ])
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertTrue(log.rstrip("\n").endswith(out.rstrip("\n")))

    def test_negative_controls_logged(self):
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertEqual(log.count("non_relocation_differences=[38, 39, 40, 41, 42, 44, 45] relocation_qualified=False"), 2)
        self.assertIn("grow_one: no 88-byte body in the build", log)

    def test_registry(self):
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        shard = "research/byte-windows/rust-alloc-lead-finish-grow64.json"
        self.assertIn(shard, bw["shards"])
        self.assertNotIn("node115-i3929-hse2-144dd50", {w["id"] for w in bw["windows"]})
        wins = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        self.assertEqual([(w["id"], w["start"], w["end"], w["dependency"]) for w in wins],
                         [("node115-alloc-lead-finish-grow64-144dd50", 0x144DD50, 0x144DDD6, "rust-alloc")])
        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]
        self.assertEqual([r["function"] for r in rec], ["finish_grow", "grow_one"])
        self.assertEqual(rec[0]["comparison"]["non_relocation_difference_offsets"], [])


if __name__ == "__main__":
    unittest.main()
