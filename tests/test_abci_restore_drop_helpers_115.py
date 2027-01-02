import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-restore-drop-helpers"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciRestoreDropHelpers115(unittest.TestCase):
    def test_bodies_compare_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        compiled = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(bodies), 102)
        credits = {}
        for rec in compiled["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = bodies[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            bad = bytearray(body)
            bad[0] ^= 0xFF
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            credits[rec["start"]] = rec["credit"]
        self.assertEqual(credits[0x3D13B10], "this packet")
        self.assertTrue(credits[0x3D13A40].startswith("node115-json-pair-cleanups-3d13a40"))
        windows = byte_progress.load_registry(REPO)["windows"]
        for start, end, wid in ((0x3D13A40, 0x3D13A68, "node115-json-pair-cleanups-3d13a40"),
                                (0x3D13B10, 0x3D13B4E, "node115-fp-abci-restore-boxed-state-drop-3d13b10")):
            self.assertEqual([w["id"] for w in windows if w["start"] < end and w["end"] > start], [wid])


if __name__ == "__main__":
    unittest.main()
