"""Controls for the rescan of the p20 rmp-serde container census (issue 11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-p04-rmp-collect-seq-rescan"


class RescanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "rescan.py"), run_name="rescan")["census"]
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        totals = self.m["verify"](self.doc, self.blob)
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]), (1, 799, 754, 1))
        starts = [r["start"] for r in self.doc["records"]]
        self.assertEqual(starts, [0x412DDE0])
        self.assertTrue(all("collect_seq" in r["symbol"] and r["id"].startswith("node115-p04-rmp-rescan-") for r in self.doc["records"]))

    def test_changed_record_rejected(self):
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m["verify"](doc, self.blob)

    def test_shard_matches_census(self):
        shard = json.loads((ROOT / "research/byte-windows/p04-rmp-rescan.json").read_bytes())
        self.assertEqual([(w["start"], w["end"]) for w in shard["windows"]],
                         [(r["start"], r["end"]) for r in self.doc["records"]])
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in shard["windows"]))


if __name__ == "__main__":
    unittest.main()
