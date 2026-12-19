"""RE-007 #3916: fast check of the committed fill liquidation record serializer comparison (no build)."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-i3916-liquidation-info-json"
sys.path.insert(0, str(ITEM))
import verify  


class LiquidationInfoJson(unittest.TestCase):
    def setUp(self):
        self.body = (ITEM / "body.bin").read_bytes()
        self.record = json.loads((ITEM / "records.json").read_text())["functions"][0]
        self.captured, self.facts = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes()).function()
        self.edges = [(r["offset"], r["kind"], r["addend"], s[3], s[3].encode() if s[2] == "str" else None)
                      for r, s in zip(self.record["relocations"], verify.SITES)]

    def test_committed_body_matches_outside_fields(self):
        self.assertEqual(verify.sha(self.body), self.record["source_sha256"])
        self.assertEqual(verify.sha(self.captured), self.record["target_body_sha256"])
        self.assertEqual(verify.compare(self.body, self.edges, self.captured), self.record["differing_offsets"])
        self.assertEqual(sorted(self.facts), [r["offset"] for r in self.record["relocations"]])
        self.assertEqual(self.record["non_relocation_equal"], len(self.body) - 4 * len(verify.SITES))

    def test_flipped_target_byte_is_rejected(self):
        bad = self.captured[:10] + bytes([self.captured[10] ^ 1]) + self.captured[11:]
        with self.assertRaises(ValueError):
            verify.compare(self.body, self.edges, bad)


if __name__ == "__main__":
    unittest.main()
