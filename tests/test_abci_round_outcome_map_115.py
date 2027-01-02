import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-round-outcome-map"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index
from dispatch import Target

PREFIX = "node115-fp-abci-round-outcome-"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciRoundOutcomeMap115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.text, = [s for s in elf_index.sections(cls.node) if s["name"] == ".text"]
        cls.windows = byte_progress.load_registry(REPO)["windows"]

    def native(self, start, end):
        off = self.text["offset"] - self.text["address"]
        return self.node[off + start:off + end]

    def test_bodies_match_target_and_reject_corruption(self):
        self.assertEqual(sha(self.node), self.data["target_sha256"])
        self.assertEqual(sha(self.node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        target = Target()
        self.assertEqual(len(self.data["records"]), 30)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.data["records"]), 7983)
        for r in self.data["records"]:
            with self.subTest(start=hex(r["start"])):
                native = self.native(r["start"], r["end"])
                self.assertEqual(target.body(r["start"]), native)
                body = self.blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
                self.assertEqual(sha(native), r["target_body_sha256"])
                self.assertEqual(sha(body), r["source_body_sha256"])
                self.assertTrue(byte_progress.compare(body, native, r["relocations"])["relocation_qualified"])
                bad = bytearray(body)
                bad[0] ^= 1
                self.assertFalse(byte_progress.compare(bytes(bad), native, r["relocations"])["relocation_qualified"])

    def test_every_relocation_destination(self):
        for r in self.data["records"]:
            self.assertEqual([f["offset"] for f in r["links"]], [f["offset"] for f in r["relocations"]])
            native = self.native(r["start"], r["end"])
            for f in r["links"]:
                at = f["offset"]
                va = r["start"] + at + 4 + int.from_bytes(native[at:at + 4], "little", signed=True)
                self.assertEqual(hex(va), f["effective_va"])

    def test_controls_are_rejected(self):
        self.assertEqual([(c["start"], c["native_bytes"], c["body_bytes"]) for c in self.data["controls"]],
                         [("0x2de4f80", 183, [203]), ("0x2de4f80", 183, [86]), ("0x24c8560", 289, [289]),
                          ("0x24be7c0", 297, [296]), ("0x23b8e90", 389, [388])])

    def test_windows_are_disjoint_and_dependency_tagged(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), {r["start"] for r in self.data["records"]})
        for r in self.data["records"]:
            w = mine[r["start"]]
            self.assertEqual(w["component"], "abci" if r["only_apply_block"] else "foundation")
            self.assertIn(w["dependency"], ("rust-core", "rust-alloc"))
            self.assertEqual([o["id"] for o in self.windows if o["target"] == "node115"
                              and o["start"] < r["end"] and o["end"] > r["start"]], [w["id"]])
        tree, = [w for w in self.windows if w["id"] == "node115-fp-abci-tree-intoiter-drop-59d11c0"]
        self.assertEqual(tree["dependency"], "rust-alloc")


if __name__ == "__main__":
    unittest.main()
