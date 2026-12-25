"""Controls for the serde_json from_trait::<NodeGossipPriorityConfig> comparison of vendored-crates part 5 (issue #11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p05-priority-from-trait"
SHARD = ROOT / "research/byte-windows/vendored-p05-priority-from-trait.json"


class PriorityFromTraitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob)

    def test_records(self):
        totals = self.m["verify"](self.doc, self.blob)
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]), (2, 744, 685, 1))
        self.assertEqual([r["start"] for r in self.doc["records"]], [0x1D74720, 0x5257CB0])
        for r in self.doc["records"]:
            self.assertEqual(r["crate"], "serde_json")
            self.assertIn("10serde_json2de10from_trait", r["symbol"])
            self.assertEqual(r["end"] - r["start"], len(self.blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]))

    def test_changed_byte_or_extent_is_rejected(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        n = row["end"] - row["start"]
        for r in changed["records"]:
            if r["source_offset"] == row["source_offset"]:
                r["source_body_sha256"] = hashlib.sha256(blob[r["source_offset"]:r["source_offset"] + n]).hexdigest()
        self.rejects(changed, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            changed = copy.deepcopy(self.doc)
            edit(changed["records"][0])
            self.rejects(changed)

    def test_shard_matches_census(self):
        shard = json.loads(SHARD.read_bytes())["windows"]
        built = self.m["windows"](self.doc)
        for w in built:
            if w.get("relocations") is None:
                del w["relocations"]
        self.assertEqual(shard, built)
        for w in shard:
            self.assertEqual((w["component"], w["dependency"]), ("node-runtime", "vendored-crates"))
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn("research/byte-windows/vendored-p05-priority-from-trait.json", registry["shards"])
        for name in ("bodies.bin", "census.json"):
            path = f"research/work-items/RE-002-node115-vendored-p05-priority-from-trait/{name}"
            self.assertEqual(registry["evidence_sha256"][path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
