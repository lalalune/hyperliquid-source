"""RE-002 vendored-crates p16: fast check of the committed EpochValues pretty JSON writer comparison (no build)."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-002-node115-vendored-p16-epoch-values"
sys.path.insert(0, str(ITEM))
verify = __import__("verify")


class EpochValuesPretty(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.blob = (ITEM / "bodies.bin").read_bytes()
        cls.records = json.loads((ITEM / "records.json").read_text(encoding='utf-8'))["windows"]

    def parts(self, r):
        body = self.blob[r["offset"]:r["offset"] + r["length"]]
        edges = [(x["offset"], x["type"], x["addend"], x["source"]) for x in r["relocations"]]
        return body, edges, self.target.body(r["start"], r["end"])

    def test_bodies_match_outside_relocation_fields(self):
        self.assertEqual([(r["start"], r["end"], r["symbol"]) for r in self.records], verify.FUNCS)
        for r in self.records:
            body, edges, captured = self.parts(r)
            self.assertEqual(verify.sha(body), r["body_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            self.assertEqual(verify.compare(body, edges, captured)[0], r["differing_offsets"])
            caller = verify.CALLERS[[f[0] for f in verify.FUNCS].index(r["start"])]
            self.assertEqual(self.target.calls_from(caller).count(r["start"]), 1)
            for x in r["relocations"]:
                if x["source"].startswith("data:"):
                    at = int(x["target"].split()[1], 16)
                    self.assertEqual(self.target.rodata(at, 12).hex(), x["source"][5:])
                else:
                    self.assertEqual(self.target.destination(r["start"], captured, x["offset"], x["type"], x["addend"]), x["target"])

    def test_registry_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-epoch-values.json").read_text(encoding='utf-8'))
        pkt_bin = str((ITEM / "bodies.bin").relative_to(ROOT))
        got = []
        for w in shard["windows"]:
            orig = w
            while orig["source"]["path"] != pkt_bin and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (orig["start"], orig["end"], orig["target_body_sha256"]))
            got.append((orig["start"], orig["end"], orig["source"]["offset"], orig["source"]["length"]))
        self.assertEqual(got, [(r["start"], r["end"], r["offset"], r["length"]) for r in self.records])

    def test_flipped_target_byte_is_rejected(self):
        body, edges, captured = self.parts(self.records[0])
        with self.assertRaises(ValueError):
            verify.compare(body, edges, captured[:10] + bytes([captured[10] ^ 1]) + captured[11:])


if __name__ == "__main__":
    unittest.main()
