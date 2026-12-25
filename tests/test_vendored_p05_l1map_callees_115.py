"""Controls for the L1Map visitor callee comparisons of vendored-crates part 5 (issue #11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p05-l1map-callees"
SHARD = ROOT / "research/byte-windows/vendored-p05-l1map-callees.json"


class L1MapCalleesTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]), (14, 10909, 9956, 8))
        self.assertEqual([r["start"] for r in self.doc["records"]], [
            0x194F450, 0x1C57DE0, 0x1DB9B00, 0x1DC1B90, 0x1DD3CA0, 0x1DD3EA0, 0x1DDD790, 0x2669CB0, 0x34A74B0,
            0x49B38C0, 0x4C2D500, 0x4D5A7D0, 0x525C7D0, 0x525D260])
        kinds = {"rmp_serde": "any_inner", "serde_json": "Access", "alloc": "DedupSortedIter"}
        self.assertEqual(sorted(r["crate"] for r in self.doc["records"]),
                         ["alloc"] * 5 + ["rmp_serde"] * 2 + ["serde_json"] * 7)
        for r in self.doc["records"]:
            self.assertIn(kinds[r["crate"]], r["symbol"])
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
        unwrapped = []
        for w, exp in zip(shard, built, strict=True):
            orig = w
            while isinstance(orig, dict) and orig != exp and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
                self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                                 (w["start"], w["end"], w["target_body_sha256"]))
            unwrapped.append(orig)
        self.assertEqual(unwrapped, built)
        for w in shard:
            dep = ("rust-core" if "drop_in_place" in w["label"] else "rust-alloc") if "DedupSortedIter" in w["label"] else "vendored-crates"
            self.assertEqual((w["component"], w["dependency"]), ("foundation", dep))
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn("research/byte-windows/vendored-p05-l1map-callees.json", registry["shards"])
        for name in ("bodies.bin", "census.json"):
            path = f"research/work-items/RE-002-node115-vendored-p05-l1map-callees/{name}"
            self.assertEqual(registry["evidence_sha256"][path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
