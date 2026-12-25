import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-001-node115-p06-rmp-pair-vec-visitor"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

IDS = {0x58C5EC0: "node115-dep-rmp-pair-vec-visitor-58c5ec0",
       0x58C6ED0: "node115-dep-rmp-pair-vec-visitor-58c6ed0"}
OWN = {0x58C5EC0: {"0x5898230", "0x64e5110", "0x594c3e0"},
       0x58C6ED0: {"0x589e730", "0x64e5120", "0x594a190"}}
COMMON = {"0x5b0d830", "0x5946e00", "0x649cef8", "0x63f0a50",
          "0x64df480", "0x64df498", "0x64df4a0", "0x64df4c0", "0x64df520"}


class RmpPairVecVisitor115(unittest.TestCase):
    def test_bodies_compare_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        windows = byte_progress.load_registry(REPO)["windows"]
        self.assertEqual([(r["start"], r["end"] - r["start"]) for r in data["records"]],
                         [(0x58C5EC0, 796), (0x58C6ED0, 796)])
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:rec["end"] - rec["start"] + off]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            self.assertEqual(result["equal_non_relocation_bytes"], 728)
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, [IDS[rec["start"]]])
            self.assertEqual({l["effective_va"] for l in rec["links"]}, COMMON | OWN[rec["start"]])
            self.assertIn("a tuple of size 2", " ".join(l.get("data", "") for l in rec["links"]))
        self.assertEqual(len(data["controls"]), 7)
        qualified = {c["control"]: any(c["relocation_qualified"].values()) for c in data["controls"]}
        self.assertEqual([k for k, v in qualified.items() if v], ["6 codegen units in crate l"])


if __name__ == "__main__":
    unittest.main()
