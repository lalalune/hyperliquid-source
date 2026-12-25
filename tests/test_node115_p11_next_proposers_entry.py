"""RE-002 vendored-crates p11: fast check of the committed serde_json serialize_entry::<str, Vec<Option<H160>>> comparison (0x259f8c0) (no build)."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-002-node115-p11-next-proposers-entry"
sys.path.insert(0, str(ITEM))
verify = __import__("verify")


class NextProposersEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.blob = (ITEM / "bodies.bin").read_bytes()
        cls.records = json.loads((ITEM / "records.json").read_text())["windows"]

    def parts(self, r):
        body = self.blob[r["offset"]:r["offset"] + r["length"]]
        edges = [(x["offset"], x["type"], x["addend"], x["source"]) for x in r["relocations"]]
        return body, edges, self.target.body(r["start"], r["end"])

    def test_bodies_match_outside_relocation_fields(self):
        self.assertEqual([(r["start"], r["end"], r["symbol"]) for r in self.records], verify.FUNCS)
        calls = self.target.direct_calls()
        bound = {}
        for r in self.records:
            body, edges, captured = self.parts(r)
            self.assertEqual(verify.sha(body), r["body_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            diffs, mask = verify.compare(body, edges, captured)
            self.assertEqual(diffs, r["differing_offsets"])
            self.assertEqual(len(body) - len(mask), r["outside_relocation_equal"])
            self.assertEqual(calls.count(r["start"]), verify.DIRECT_CALLS[r["symbol"]])
            for x in r["relocations"]:
                dest = self.target.destination(r["start"], captured, x["offset"], x["type"])
                self.assertEqual(dest, x["target"])
                self.assertEqual(bound.setdefault(x["source"], dest), dest)

    def test_registry_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p11-next-proposers-entry.json").read_text())
        got = [(w["start"], w["end"], w["source"]["offset"], w["source"]["length"]) for w in shard["windows"]]
        self.assertEqual(got, [(r["start"], r["end"], r["offset"], r["length"]) for r in self.records])

    def test_flipped_target_byte_is_rejected(self):
        body, edges, captured = self.parts(self.records[0])
        with self.assertRaises(ValueError):
            verify.compare(body, edges, captured[:10] + bytes([captured[10] ^ 1]) + captured[11:])


if __name__ == "__main__":
    unittest.main()
