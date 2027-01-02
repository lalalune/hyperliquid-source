# RE-007 #3916: fast check of the committed FundingTracker constructor packet (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-i3916-funding-tracker-new"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class FundingTrackerNew(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.body = (ITEM / "body.bin").read_bytes()
        cls.record = json.loads((ITEM / "records.json").read_text(encoding='utf-8'))["functions"][0]
        cls.edges = []
        for e, b in zip(cls.record["relocations"], cls.record["bindings"]):
            data = b""
            if b["source"].startswith("data:"):
                data = bytes(32)
            cls.edges.append((e["offset"], e["kind"], e["addend"], b["source"], data))

    def test_committed_body_is_relocation_qualified(self):
        r = self.record
        captured, owners = self.target.function(verify.F)
        self.assertEqual(verify.sha(self.body), r["source_sha256"])
        self.assertEqual(verify.sha(captured), r["target_body_sha256"])
        self.assertEqual([list(o) for o in owners], r["caller_fdes"])
        diffs, facts, relaxed = verify.compare(verify.F, self.body, self.edges, captured, self.target)
        self.assertEqual(diffs, r["differing_offsets"])
        self.assertEqual(relaxed, r["relaxed_offsets"])
        self.assertEqual(relaxed, [0x2A, 0x2B, 0x2C])
        self.assertEqual(self.body[0x2A:0x2D], bytes.fromhex("4c8b3d"))
        self.assertEqual(captured[0x2A:0x2D], bytes.fromhex("49c7c7"))
        self.assertEqual([facts[b["offset"]] for b in r["bindings"]], [b["target"] for b in r["bindings"]])
        self.assertEqual(r["non_relocation_equal"], 870)

    def test_relocations_resolve(self):
        targets = [b["target"] for b in self.record["bindings"]]
        self.assertEqual(len(targets), 20)
        self.assertEqual(sum("direct call to FDE 3f11000" in x for x in targets), 4)
        self.assertTrue(any("TLS tp-1104" in x for x in targets))
        self.assertTrue(any("JUMP_SLOT _Unwind_Resume" in x for x in targets))

    def test_flipped_target_byte_is_rejected(self):
        captured, _ = self.target.function(verify.F)
        for at in (10, 0x2B, 0x2D):
            bad = captured[:at] + bytes([captured[at] ^ 1]) + captured[at + 1:]
            with self.assertRaises(ValueError):
                verify.compare(verify.F, self.body, self.edges, bad, self.target)


if __name__ == "__main__":
    unittest.main()
