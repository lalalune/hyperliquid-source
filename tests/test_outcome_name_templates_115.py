# RE-007 #3916: fast check of the committed outcome name template comparisons (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-i3916-outcome-name-templates"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class OutcomeNameTemplates(unittest.TestCase):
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

    def test_expand_calls_resolve_to_the_expander(self):
        r = self.records[1]
        calls = [b for b in r["bindings"] if b["source"] == "outcome_names::outcome::expand"]
        self.assertEqual(len(calls), 4)
        self.assertTrue(all("FDE 4491460..44917d5" in b["target"] for b in calls))

    def test_flipped_target_byte_is_rejected(self):
        for f, r, body, edges in self.parts():
            captured, _ = self.target.function(f)
            bad = captured[:10] + bytes([captured[10] ^ 1]) + captured[11:]
            with self.assertRaises(ValueError):
                verify.compare(f, body, edges, bad, self.target)


if __name__ == "__main__":
    unittest.main()
