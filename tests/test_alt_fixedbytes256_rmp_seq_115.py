"""RE-002: fast check of the committed FixedBytes<256> MessagePack visit_seq packet (node 115 0x3d44200), no build."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-002-node115-alt-fixedbytes256-rmp-seq"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class AltFixedBytes256RmpSeq(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.body = (ITEM / "body.bin").read_bytes()
        cls.record = json.loads((ITEM / "records.json").read_text())["functions"][0]
        cls.edges = [(e["offset"], e["kind"], e["addend"], b["source"])
                     for e, b in zip(cls.record["relocations"], cls.record["bindings"])]
        cls.refs = verify.load_refs(cls.record)

    def test_committed_body_is_relocation_qualified(self):
        r = self.record
        captured = self.target.function(verify.F)
        self.assertEqual(verify.sha(self.body), r["source_sha256"])
        self.assertEqual(verify.sha(captured), r["target_body_sha256"])
        diffs, facts = verify.compare(verify.F, self.body, self.edges, self.refs, captured, self.target)
        self.assertEqual(diffs, r["differing_offsets"])
        self.assertEqual([facts[b["offset"]] for b in r["bindings"]], [b["target"] for b in r["bindings"]])
        self.assertEqual((r["raw_equal"], r["non_relocation_equal"]), (863, 858))
        self.assertEqual((r["component"], r["dependency"]), ("foundation", "vendored-crates"))

    def test_relocations_resolve(self):
        targets = [b["target"] for b in self.record["bindings"]]
        self.assertEqual(len(targets), 10)
        self.assertEqual(sum("RELATIVE 14bae70" in x for x in targets), 2)
        self.assertEqual(sum("direct call to FDE 3d470d0" in x for x in targets), 2)
        self.assertEqual(sum("failed to fill whole buffer" in x for x in targets), 2)
        self.assertTrue(any(x.startswith("jump table") and "7 entries" in x for x in targets))
        self.assertTrue(any("direct call to FDE 3d57fc0" in x for x in targets))

    def test_tampering_is_rejected(self):
        captured = self.target.function(verify.F)
        for at in (0, 0x15D, 0x381):
            bad = captured[:at] + bytes([captured[at] ^ 1]) + captured[at + 1:]
            with self.assertRaises(ValueError):
                verify.compare(verify.F, self.body, self.edges, self.refs, bad, self.target)
        off = next(o for o, r in self.refs.items() if len(r) == 3)
        blob, inner, nm = self.refs[off]
        bad = dict(self.refs)
        bad[off] = (blob, [(0, 2, inner[0][2] + 4, "")] + inner[1:], nm)
        with self.assertRaises(ValueError):
            verify.compare(verify.F, self.body, self.edges, bad, captured, self.target)


if __name__ == "__main__":
    unittest.main()
