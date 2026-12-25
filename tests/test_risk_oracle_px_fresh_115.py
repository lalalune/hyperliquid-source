# RE-001 #3914: fast check of the committed risk oracle price freshness comparison (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-001-node115-oracle-px-fresh-38bb170"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class RiskOraclePxFresh(unittest.TestCase):
    def setUp(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.body = (ITEM / "body.bin").read_bytes()
        self.record = json.loads((ITEM / "records.json").read_text())

    def edges(self):
        data = self.record["data_hex"]
        return [(r["offset"], r["kind"], r["addend"],
                 ("const:" if s[5] == "const" else "anon.") if s[3] is None else "", s[3],
                 bytes.fromhex(data.get(str(r["offset"]), "")))
                for r, s in zip(self.record["relocations"], verify.SITES)]

    def test_committed_body_matches_outside_fields(self):
        captured, facts, read, owners = verify.target(self.data)
        self.assertEqual(verify.sha(self.body), self.record["source_sha256"])
        self.assertEqual(verify.sha(captured), self.record["target_body_sha256"])
        self.assertEqual([list(o) for o in owners], self.record["caller_fdes"])
        self.assertEqual(verify.compare(self.body, self.edges(), captured, read), self.record["differing_offsets"])
        self.assertEqual(sorted(facts), [r["offset"] for r in self.record["relocations"]])

    def test_flipped_target_byte_is_rejected(self):
        captured, _, read, _ = verify.target(self.data)
        bad = captured[:10] + bytes([captured[10] ^ 1]) + captured[11:]
        with self.assertRaises(ValueError):
            verify.compare(self.body, self.edges(), bad, read)


if __name__ == "__main__":
    unittest.main()
