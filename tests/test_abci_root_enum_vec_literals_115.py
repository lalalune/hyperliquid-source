import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-root-enum-vec-literals"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

UNITS = {0x5AAD470: (77, 69, "0x59d8041"), 0x59DCD10: (85, 77, "0x59d80ea")}


class AbciRootEnumVecLiterals115(unittest.TestCase):
    def test_bodies_links_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(blob), 77 + 85)
        windows = byte_progress.load_registry(REPO)["windows"]
        self.assertEqual(sorted(r["start"] for r in data["records"]), sorted(UNITS))
        for rec in data["records"]:
            size, equal, site = UNITS[rec["start"]]
            self.assertEqual(rec["end"] - rec["start"], size)
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + size]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertEqual(result["equal_non_relocation_bytes"], equal)
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual(sorted(l["destination"] for l in rec["links"]), ["0x141e264", "0x6355830"])
            self.assertEqual(rec["call_sites"], [site])
            self.assertIn(hex(rec["start"]), data["census"][rec["role"]])
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-root-enum-vec-literal-%x" % rec["start"]])
        self.assertEqual((len(data["census"]["vec_literal_2"]), len(data["census"]["vec_literal_4"])), (160, 33))
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))


if __name__ == "__main__":
    unittest.main()
