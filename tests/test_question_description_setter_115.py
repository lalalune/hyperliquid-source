# RE-007 #3916: fast check of the committed question description setter candidate (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-i3916-question-description-setter"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class QuestionDescriptionSetter(unittest.TestCase):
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

    def test_committed_body_differs_only_in_store_order(self):
        for f, r, body, edges in self.parts():
            captured, owners = self.target.function(f)
            self.assertEqual(verify.sha(body), r["source_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            self.assertEqual([list(o) for o in owners], r["caller_fdes"])
            diffs, facts = verify.compare(f, body, edges, captured, self.target)
            self.assertEqual(diffs, r["differing_offsets"])
            self.assertEqual(verify.ALLOWED, list(range(0xB1, 0xBA)))
            self.assertEqual(captured[0xB1:0xBA], bytes.fromhex("4c897318" "66c7035801"))
            self.assertEqual(body[0xB1:0xBA], bytes.fromhex("66c7035801" "4c897318"))
            self.assertEqual([facts[b["offset"]] for b in r["bindings"]], [b["target"] for b in r["bindings"]])

    def test_relocations_resolve(self):
        targets = [b["target"] for b in self.records[0]["bindings"]]
        self.assertEqual(len(targets), 9)
        self.assertTrue(any("direct call to FDE 3ed2b10" in x for x in targets))
        self.assertTrue(any("map.rs:820:30" in x for x in targets))

    def test_flipped_target_byte_is_rejected(self):
        for f, r, body, edges in self.parts():
            captured, _ = self.target.function(f)
            bad = captured[:10] + bytes([captured[10] ^ 1]) + captured[11:]
            with self.assertRaises(ValueError):
                verify.compare(f, body, edges, bad, self.target)


if __name__ == "__main__":
    unittest.main()
