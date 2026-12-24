# RE-007 #3920: fast check of the committed per-dex asset setting comparison (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-node115-dexreg-asset-setting"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class DexregAssetSetting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.bodies = (ITEM / "body.bin").read_bytes()
        cls.records = json.loads((ITEM / "records.json").read_text())["functions"]

    def parts(self):
        pos = 0
        for f, r in zip(verify.FUNCS, self.records):
            size = r["end"] - r["start"]
            body = self.bodies[pos:pos + size]
            pos += size
            edges = [(e["offset"], e["kind"], e["addend"], b["source"], bytes.fromhex(r["data_hex"].get(str(e["offset"]), "")))
                     for e, b in zip(r["relocations"], r["bindings"])]
            yield f, r, body, edges
        self.assertEqual(pos, len(self.bodies))

    def test_committed_bodies_match_outside_fields(self):
        for f, r, body, edges in self.parts():
            captured, owners = self.target.function(f)
            self.assertEqual(verify.sha(body), r["source_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            self.assertEqual([list(o) for o in owners], r["caller_fdes"])
            diffs, facts = verify.compare(f, body, edges, captured, self.target)
            self.assertEqual(diffs, r["differing_offsets"])
            self.assertEqual([facts[b["offset"]] for b in r["bindings"]], [b["target"] for b in r["bindings"]])

    def test_relocations_resolve(self):
        targets = [b["target"] for b in self.records[0]["bindings"]]
        self.assertEqual(len(targets), 9)
        self.assertEqual(sum("direct call to FDE 47172c0.." in x for x in targets), 1)
        self.assertEqual(sum("direct call to FDE 3ed2910.." in x for x in targets), 1)
        self.assertEqual(sum("indexmap/src/map.rs:762:26" in x for x in targets), 1)
        self.assertEqual(sum("RELATIVE 1680cbf" in x for x in targets), 1)
        self.assertEqual(sum("0000000000001440" in x for x in targets), 1)

    def test_nothing_differs_outside_fields(self):
        r = self.records[0]
        masked = set(o + k for o in (e["offset"] for e in r["relocations"]) for k in range(4))
        self.assertEqual(sorted(set(r["differing_offsets"]) - masked), [])
        self.assertEqual(r["non_relocation_equal"], 311)

    def test_flipped_target_byte_is_rejected(self):
        for f, r, body, edges in self.parts():
            captured, _ = self.target.function(f)
            bad = captured[:10] + bytes([captured[10] ^ 1]) + captured[11:]
            with self.assertRaises(ValueError):
                verify.compare(f, body, edges, bad, self.target)


if __name__ == "__main__":
    unittest.main()
