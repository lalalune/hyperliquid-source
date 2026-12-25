import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-p05-user-name-deque-fold"
SHARD = ROOT / "research/byte-windows/dep-rust-core-p05-user-name-deque-fold.json"


class UserNameDequeFoldTest(unittest.TestCase):
    def test_bodies_against_target_and_corrupted_records(self):
        census = runpy.run_path(str(PACKET / "census.py"))
        doc, blob = census["load"]()
        self.assertEqual(census["verify"](doc, blob)["windows"], len(doc["records"]))
        self.assertEqual(census["self_test"](doc, blob), 5)

    def test_eleven_windows(self):
        doc = json.loads((PACKET / "census.json").read_text())
        starts = [0x4fcfc60, 0x4fd2870, 0x4fd6d30, 0x4fd73d0, 0x4fd8460, 0x4fd8ae0, 0x4fdae40, 0x4fde0d0, 0x4fe05c0, 0x4fe0ad0, 0x5845e40]
        self.assertEqual([r["start"] for r in doc["records"]], starts)
        self.assertEqual(doc["totals"]["bytes"], 9376)
        standins = {0x4fd6d30, 0x4fd73d0, 0x4fd8ae0, 0x4fdae40, 0x4fe0ad0, 0x5845e40}
        for r in doc["records"]:
            diffs = r["callee_differences"]
            if r["start"] in standins:
                self.assertIn(len(diffs), (2, 4, 6))
                self.assertTrue(all(d.startswith("callee ") for d in diffs))
            else:
                self.assertEqual(diffs, [])

    def test_shard_follows_the_census(self):
        doc = json.loads((PACKET / "census.json").read_text())
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["id"]) for w in windows], [(r["start"], r["end"], r["id"]) for r in doc["records"]])
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), registry["shards"])


if __name__ == "__main__":
    unittest.main()
