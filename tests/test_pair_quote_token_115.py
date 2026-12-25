# RE-007 #3916: fast check of the committed pair quote-token comparison (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-i3916-pair-quote-token"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class PairQuoteToken(unittest.TestCase):
    def setUp(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.body = (ITEM / "body.bin").read_bytes()
        self.record = json.loads((ITEM / "records.json").read_text())

    def edges(self):
        return [(r["offset"], r["kind"], r["addend"], "", s[2])
                for r, s in zip(self.record["relocations"], verify.SITES)]

    def test_committed_body_matches_outside_fields(self):
        captured, facts = verify.target(self.data)
        self.assertEqual(verify.sha(self.body), self.record["source_sha256"])
        self.assertEqual(verify.sha(captured), self.record["target_body_sha256"])
        self.assertEqual(verify.compare(self.body, self.edges(), captured), self.record["differing_offsets"])
        self.assertEqual(sorted(facts), [r["offset"] for r in self.record["relocations"]])

    def test_flipped_target_byte_is_rejected(self):
        captured, _ = verify.target(self.data)
        bad = captured[:10] + bytes([captured[10] ^ 1]) + captured[11:]
        with self.assertRaises(ValueError):
            verify.compare(self.body, self.edges(), bad)


if __name__ == "__main__":
    unittest.main()
