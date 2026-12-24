import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-modify-inline-23e7280"
sys.path.insert(0, str(REPO / "tools"))
import elf_index

BUILT = {0x23E7280: (1710, 399), 0x23E7940: (1707, 396)}


class ModifyInline115(unittest.TestCase):
    def test_partial_bodies(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(sorted(r["start"] for r in data["records"]), sorted(BUILT))
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(len(native), 1726)
            self.assertEqual(len(body), BUILT[rec["start"]][0])
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0x88", "0x88"))
            masked = rec["instruction_alignment"]["registers_masked"]
            self.assertEqual((masked["target_instructions"], masked["equal_instructions"]), (408, BUILT[rec["start"]][1]))
            for pos in range(len(body)):  # single-bit corruption control
                bad = bytearray(body)
                bad[pos] ^= 1 << pos % 8
                self.assertNotEqual(hashlib.sha256(bad).hexdigest(), rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
