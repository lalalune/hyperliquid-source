# RE-007 #3916: fast check of the committed HIP-3 DEX user switch packet (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-007-i3916-dex-user-switch"
sys.path.insert(0, str(ITEM))
import verify  # noqa: E402


class DexUserSwitch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target((ROOT / "artifacts/node/115/hl-node").read_bytes())
        cls.body = (ITEM / "body.bin").read_bytes()
        cls.record = json.loads((ITEM / "records.json").read_text())["functions"][0]
        cls.edges = [(e["offset"], e["kind"], e["addend"], b["source"], b"")
                     for e, b in zip(cls.record["relocations"], cls.record["bindings"])]

    def test_committed_body_is_relocation_qualified(self):
        r = self.record
        captured, owners = self.target.function(verify.F)
        self.assertEqual(verify.sha(self.body), r["source_sha256"])
        self.assertEqual(verify.sha(captured), r["target_body_sha256"])
        self.assertEqual([list(o) for o in owners], r["caller_fdes"])
        diffs, facts = verify.compare(verify.F, self.body, self.edges, captured, self.target)
        self.assertEqual(diffs, r["differing_offsets"])
        self.assertEqual([facts[b["offset"]] for b in r["bindings"]], [b["target"] for b in r["bindings"]])
        self.assertEqual(r["non_relocation_equal"], 790)
        self.assertEqual(r["component"], "dex-registry")

    def test_relocations_resolve(self):
        targets = [b["target"] for b in self.record["bindings"]]
        self.assertEqual(len(targets), 8)
        self.assertEqual(sum("direct call to FDE 455ada0" in x for x in targets), 2)
        self.assertEqual(sum("GLOB_DAT memcmp" in x for x in targets), 2)
        self.assertTrue(any("direct call to FDE 3cd1190" in x for x in targets))
        self.assertTrue(any("direct call to FDE 3f16e60" in x for x in targets))

    def test_callers_are_dex_registry_handlers(self):
        _, owners = self.target.function(verify.F)
        self.assertEqual(sorted(o[0] for o in owners), [0x2C4D2F0, 0x55B8420, 0x55B93F0])

    def test_flipped_target_byte_is_rejected(self):
        captured, _ = self.target.function(verify.F)
        for at in (10, 0x30F, 0x331):
            bad = captured[:at] + bytes([captured[at] ^ 1]) + captured[at + 1:]
            with self.assertRaises(ValueError):
                verify.compare(verify.F, self.body, self.edges, bad, self.target)


if __name__ == "__main__":
    unittest.main()
