"""Controls for the serde_path_to_error Wrap visitor comparisons of vendored-crates part 11 (issue #11389)."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-node115-p11-path-to-error-wrap"
PACKET = ROOT / REL
SHARD = ROOT / "research/byte-windows/dep-p11-path-to-error-wrap.json"


class PathToErrorWrapTests(unittest.TestCase):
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
        self.assertEqual((totals["fdes"], totals["bytes"], totals["raw_equal_bytes"], totals["shapes"]), (5, 1984, 1765, 5))
        self.assertEqual([r["start"] for r in self.doc["records"]], [0x1FB0D00, 0x2692620, 0x26926B0, 0x26927C0, 0x26EC5E0])
        self.assertEqual([r["crate"] for r in self.doc["records"]], ["serde"] + ["serde_path_to_error"] * 4)
        for r, part in zip(self.doc["records"], ("TaggedContentVisitor", "9visit_f64", "9visit_i64", "9visit_u64", "13next_key_seed")):
            self.assertIn(part, r["symbol"])

    def test_one_unit_override(self):
        text = (PACKET / "Cargo.toml").read_text()
        self.assertIn("[profile.release.package.serde_path_to_error]\ncodegen-units = 1\n", text)

    def test_changed_byte_or_extent_is_rejected(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        n = row["end"] - row["start"]
        changed["records"][0]["source_body_sha256"] = hashlib.sha256(blob[row["source_offset"]:row["source_offset"] + n]).hexdigest()
        self.rejects(changed, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            changed = copy.deepcopy(self.doc)
            edit(changed["records"][0])
            self.rejects(changed)

    def test_shard_matches_census(self):
        shard = json.loads(SHARD.read_bytes())["windows"]
        self.assertEqual(shard, self.m["windows"](self.doc))
        for w in shard:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn("research/byte-windows/dep-p11-path-to-error-wrap.json", registry["shards"])
        for name in ("bodies.bin", "census.json"):
            path = f"{REL}/{name}"
            self.assertEqual(registry["evidence_sha256"][path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
