import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-executed-rows"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index
from dispatch import Target

PREFIX = "node115-fp-abci-executed-rows-"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciExecutedRows115(unittest.TestCase):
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
        self.assertEqual(len(self.data["records"]), 48)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.data["records"]), 5280)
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

    def test_layout_evidence(self):
        self.assertEqual(self.data["tree_node_offsets"], {"map_drop": ["0xb0", "0x194", "0x196", "0x198"],
                                                          "map_next_back": ["0x160", "0x1c0", "0x1c2", "0x1c8"]})
        tables = 0
        for r in self.data["records"]:
            for f in r["links"]:
                if "jump_table" in f:
                    va = int(f["effective_va"], 16)
                    rodata, = [s for s in elf_index.sections(self.node) if s["name"] == ".rodata"]
                    at = rodata["offset"] + va - rodata["address"]
                    self.assertEqual([va - r["start"] + int.from_bytes(self.node[at + 4 * k:at + 4 * k + 4], "little", signed=True)
                                      for k in range(13)], f["jump_table"])
                    tables += 1
        self.assertEqual(tables, 5)

    def test_controls_are_rejected(self):
        self.assertEqual(len(self.data["controls"]), 4)
        for c in self.data["controls"]:
            self.assertFalse(c["bytes_equal"] and c["jump_table_equal"] is not False, c["control"])

    def test_windows_are_disjoint_and_dependency_tagged(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), {r["start"] for r in self.data["records"]})
        for r in self.data["records"]:
            w = mine[r["start"]]
            if r["role"] == "map_next_back":
                self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))
            else:
                self.assertEqual(w["component"], "abci" if r["called_by_abci_only"] else "foundation")
                self.assertIn(w["dependency"], ("rust-core", "rust-alloc"))
            self.assertEqual([o["id"] for o in self.windows if o["target"] == "node115"
                              and o["start"] < r["end"] and o["end"] > r["start"]], [w["id"]])


if __name__ == "__main__":
    unittest.main()
