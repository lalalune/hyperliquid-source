"""Controls for the buffered-content L1Map reader comparisons of vendored-crates part 5 (issue #11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p05-content-rows"
SHARD = ROOT / "research/byte-windows/vendored-p05-content-rows.json"


class ContentRowsTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]), (12, 16554, 14944, 9))
        self.assertEqual([r["start"] for r in self.doc["records"]], [0x1DD6880, 0x1FB3AB0, 0x1FB6F30, 0x1FBDC20, 0x1FC14D0, 0x1FC6BB0, 0x1FC85D0, 0x26F8A10, 0x273EBC0, 0x5688E50, 0x5689BB0, 0x568B0A0])
        kinds = {"serde": "ContentDeserializer", "serde_json": "SeqAccess", "serde_path_to_error": "CaptureKey",
                 "first-party": "NodeInfoRequest"}
        self.assertEqual(sorted(r["crate"] for r in self.doc["records"]),
                         ["first-party"] + ["serde"] * 9 + ["serde_json", "serde_path_to_error"])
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
        def orig_row(w, want):
            cur = w
            while isinstance(cur, dict) and cur != want and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            return cur
        self.assertEqual(len(shard), len(built))
        for w, want in zip(shard, built):
            self.assertEqual((w["id"], w["start"], w["end"], w["target_body_sha256"]),
                             (want["id"], want["start"], want["end"], want["target_body_sha256"]))
            self.assertEqual(orig_row(w, want), want)
        for w in shard:
            if w["start"] == 0x273EBC0:
                self.assertEqual(w["component"], "info-api")
                self.assertNotIn("dependency", w)
            else:
                self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn("research/byte-windows/vendored-p05-content-rows.json", registry["shards"])
        for name in ("bodies.bin", "census.json"):
            path = f"research/work-items/RE-002-node115-vendored-p05-content-rows/{name}"
            self.assertEqual(registry["evidence_sha256"][path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
