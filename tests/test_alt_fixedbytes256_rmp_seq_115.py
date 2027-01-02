"""RE-002: fast check of the committed FixedBytes<256> and <20> MessagePack visit_seq packet (node 115 0x3d44200, 0x3d45d80), no build."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-002-node115-alt-fixedbytes256-rmp-seq"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class AltFixedBytesRmpSeq(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.bodies = (ITEM / "bodies.bin").read_bytes()
        cls.records = json.loads((ITEM / "records.json").read_text(encoding='utf-8'))["functions"]

    def case(self, i):
        f, r = verify.FUNCS[i], self.records[i]
        body = self.bodies[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]
        edges = [(e["offset"], e["kind"], e["addend"], b["source"]) for e, b in zip(r["relocations"], r["bindings"])]
        return f, r, body, edges, verify.load_refs(r)

    def test_committed_bodies_are_relocation_qualified(self):
        want = [(863, 858, 10), (759, 754, 9)]
        for i in range(2):
            f, r, body, edges, refs = self.case(i)
            self.assertEqual(r["key"], f["key"])
            captured = self.target.function(f)
            self.assertEqual(verify.sha(body), r["source_sha256"])
            self.assertEqual(verify.sha(captured), r["target_body_sha256"])
            diffs, facts = verify.compare(f, body, edges, refs, captured, self.target)
            self.assertEqual(diffs, r["differing_offsets"])
            self.assertEqual([facts[b["offset"]] for b in r["bindings"]], [b["target"] for b in r["bindings"]])
            self.assertEqual((r["raw_equal"], r["non_relocation_equal"], len(edges)), want[i])
            self.assertEqual((r["component"], r["dependency"]), ("foundation", "vendored-crates"))

    def test_relocations_resolve(self):
        for i, closure in ((0, "3d470d0"), (1, "3d46d90")):
            targets = [b["target"] for b in self.records[i]["bindings"]]
            self.assertEqual(sum("RELATIVE 14bae70" in x for x in targets), 2)
            self.assertEqual(sum("direct call to FDE " + closure in x for x in targets), 2)
            self.assertEqual(sum("failed to fill whole buffer" in x for x in targets), 2)
            self.assertTrue(any(x.startswith("jump table") and "7 entries" in x for x in targets))
            self.assertTrue(any("direct call to FDE 3d57fc0" in x for x in targets))

    def test_tampering_is_rejected(self):
        for i in range(2):
            f, r, body, edges, refs = self.case(i)
            captured = self.target.function(f)
            for at in (0, 0x100, len(captured) - 1):
                bad = captured[:at] + bytes([captured[at] ^ 1]) + captured[at + 1:]
                with self.assertRaises(ValueError):
                    verify.compare(f, body, edges, refs, bad, self.target)
            off = next(o for o, x in refs.items() if len(x) == 3)
            blob, inner, nm = refs[off]
            bad = dict(refs)
            bad[off] = (blob, [(0, 2, inner[0][2] + 4, "")] + inner[1:], nm)
            with self.assertRaises(ValueError):
                verify.compare(f, body, edges, bad, captured, self.target)


if __name__ == "__main__":
    unittest.main()
