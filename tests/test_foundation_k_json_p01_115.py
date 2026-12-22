import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-foundation-k-json-p01"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

START = 0x56183D0


class FoundationKJsonP01115(unittest.TestCase):
    def test_body_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(blob), 394)
        rec, = data["records"]
        self.assertEqual(rec["start"], START)
        off = text["offset"] + rec["start"] - text["address"]
        native = node[off:off + rec["end"] - rec["start"]]
        body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], result["non_relocation_bytes"])
        bad = bytearray(body)
        bad[0] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        self.assertEqual(len(rec["links"]), len(rec["relocations"]))
        self.assertEqual(sorted(l["rodata"] for l in rec["links"] if "rodata" in l), ["hb", "hbm", "lrch", "vs"])
        self.assertEqual(rec["call_sites"], ["0x50dde6d"])
        self.assertEqual(data["census"], ["0x56183d0"])
        self.assertEqual(data["unmatched_twin"]["start"], "0x15a3ac0")
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual([w["id"] for w in hits], ["node115-foundation-k-json-56183d0"])
        self.assertEqual(hits[0]["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
