import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-root-node-drop"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciRootNodeDrop115(unittest.TestCase):
    def test_both_copies_compare_bind_and_register(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        blob = (PACKET / "bodies.bin").read_bytes()
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        recs = data["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], [(0x41C70D0, 0x41C720C), (0x3D95590, 0x3D956CC)])
        windows = byte_progress.load_registry(REPO)["windows"]
        for rec in recs:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + 316]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertEqual(result["equal_non_relocation_bytes"], 280)
            bad = bytearray(body)
            bad[0x18] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            vas = sorted(r["effective_va"] for r in rec["links"])
            self.assertEqual(len(vas), 9)
            self.assertEqual(vas.count("0x64df4a0"), 4)
            self.assertEqual(vas.count("0x3d95590"), 2)
            self.assertIn("0x41d4490", vas)
            self.assertIn("0x63f0a50", vas)
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-root-node-drop-%x" % rec["start"]])
        self.assertEqual(len(recs[0]["call_sites"]), 44)
        self.assertTrue(all(c["window"].startswith("node115-fp-elf-root-group-") for c in recs[0]["call_sites"]))
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))


if __name__ == "__main__":
    unittest.main()
