import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p05-float88-sorts"
SHARD = ROOT / "research/byte-windows/dep-rust-core-p05-float88-sorts.json"


class Float88SortsTest(unittest.TestCase):
    def test_bodies_against_target_and_corrupted_records(self):
        census = runpy.run_path(str(PACKET / "census.py"))
        doc, blob = census["load"]()
        self.assertEqual(census["verify"](doc, blob)["windows"], len(doc["records"]))
        self.assertEqual(census["self_test"](doc, blob), 5)

    def test_eight_windows_of_the_family(self):
        doc = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([r["start"] for r in doc["records"]], [0x2e9d6b0, 0x2e9e490, 0x2ed0380, 0x2ed2e40, 0x2ed9910, 0x2eda1b0, 0x2edb8d0, 0x2ef1b80])
        self.assertEqual(doc["totals"]["bytes"], 9400)

    def test_shard_follows_the_census(self):
        doc = json.loads((PACKET / "census.json").read_text())
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["id"]) for w in windows], [(r["start"], r["end"], r["id"]) for r in doc["records"]])
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), registry["shards"])


if __name__ == "__main__":
    unittest.main()
