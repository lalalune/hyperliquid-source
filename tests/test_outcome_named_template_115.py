# RE-007 #3920: fast check of the committed named outcome template check comparison (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-node115-outcome-named-template"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class OutcomeNamedTemplate(unittest.TestCase):
    def setUp(self):
        self.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        self.bodies = (ITEM / "body.bin").read_bytes()
        self.records = json.loads((ITEM / "records.json").read_text())["functions"]

    def parts(self):
        pos = 0
        for f, r in zip(verify.FUNCS, self.records):
            size = r["end"] - r["start"]
            body = self.bodies[pos:pos + size]
            pos += size
            edges = [(e["offset"], e["kind"], e["addend"], "data:" if s[2] == "str" else "",
                      "" if s[2] == "str" else s[3], s[3] if s[2] == "str" else b"")
                     for e, s in zip(r["relocations"], f["sites"])]
            yield f, r, body, edges
        self.assertEqual(pos, len(self.bodies))

    def test_committed_body_matches_outside_fields(self):
        for f, r, body, edges in self.parts():
            captured, facts, owners = self.target.function(f)
            self.assertEqual(verify.sha(body), r["source_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            self.assertEqual([list(o) for o in owners], r["caller_fdes"])
            self.assertEqual(verify.compare(f, body, edges, captured, self.target), r["differing_offsets"])
            self.assertEqual(sorted(facts), [e["offset"] for e in r["relocations"]])
            self.assertEqual(r["non_relocation_equal"], len(body) - 4 * len(edges))

    def test_flipped_target_byte_is_rejected(self):
        for f, r, body, edges in self.parts():
            captured, _, _ = self.target.function(f)
            bad = captured[:10] + bytes([captured[10] ^ 1]) + captured[11:]
            with self.assertRaises(ValueError):
                verify.compare(f, body, edges, bad, self.target)


if __name__ == "__main__":
    unittest.main()
