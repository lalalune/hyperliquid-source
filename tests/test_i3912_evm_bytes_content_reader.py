"""RE-001 i3912: fast check of the committed EvmBytes ContentDeserializer visitor comparison (no build)."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-001-i3912-evm-bytes-content-reader"
SHARD = ROOT / "research/byte-windows/fp-action-wire-i3912-evm-bytes-content.json"
sys.path.insert(0, str(ITEM))
verify = __import__("verify")
REGISTERED_HERE = [0x3B54430, 0x3B54B10]


class EvmBytesContentReader(unittest.TestCase):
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
        bound = {}
        for r in self.records:
            body, edges, captured = self.parts(r)
            self.assertEqual(verify.sha(body), r["body_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            diffs, mask = verify.compare(body, edges, captured)
            self.assertEqual(diffs, r["differing_offsets"])
            self.assertEqual(len(body) - len(mask), r["outside_relocation_equal"])
            for x in r["relocations"]:
                dest = self.target.destination(r["start"], captured, x["offset"], x["type"])
                self.assertEqual(dest, x["target"])
                self.assertEqual(bound.setdefault(x["source"], dest), dest)

    def test_registry_windows(self):
        shard = json.loads(SHARD.read_text())
        pkt_bin = str((ITEM / "bodies.bin").relative_to(ROOT))
        got = []
        for w in shard["windows"]:
            orig = w
            while orig["source"]["path"] != pkt_bin and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (orig["start"], orig["end"], orig["target_body_sha256"]))
            got.append((orig["start"], orig["end"], orig["source"]["offset"], orig["source"]["length"]))
        want = [(r["start"], r["end"], r["offset"], r["length"]) for r in self.records if r["start"] in REGISTERED_HERE]
        self.assertEqual(got, want)

    def test_flipped_target_byte_is_rejected(self):
        body, edges, captured = self.parts(self.records[1])
        with self.assertRaises(ValueError):
            verify.compare(body, edges, captured[:10] + bytes([captured[10] ^ 1]) + captured[11:])


if __name__ == "__main__":
    unittest.main()
