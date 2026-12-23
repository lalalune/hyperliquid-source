# RE-002 issue 11389 (p12): fast check of the two committed outcome deployer writer copies with Time folded (no build).
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-002-i11389-p12-deployer-time"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest  # noqa: E402
from elf_index import sections  # noqa: E402


class DeployerTimeFolded(unittest.TestCase):
    def setUp(self):
        self.blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.proof = json.loads((ITEM / "bindings.json").read_text())
        self.code = bytes.fromhex((ITEM / "rebuilt.hex").read_text().strip())

    def linked(self, start, size):
        text = [s for s in sections(self.blob) if s["name"] == ".text"][0]
        at = start - text["address"] + text["offset"]
        return self.blob[at:at + size]

    def test_committed_bodies_match_outside_relocations(self):
        self.assertEqual(digest(self.blob), self.proof["target_sha256"])
        starts = [(r["start"], r["end"] - r["start"]) for r in self.proof["records"]]
        self.assertEqual(starts, [(0x4D7B9D0, 559), (0x275B160, 559)])
        for record in self.proof["records"]:
            size = record["end"] - record["start"]
            body = self.code[record["source_offset"]:record["source_offset"] + size]
            linked = self.linked(record["start"], size)
            self.assertEqual(linked.hex(), record["target_hex"])
            self.assertEqual(digest(body), record["source_body_sha256"])
            metrics = compare(body, linked, record["relocations"])
            self.assertTrue(metrics["relocation_qualified"])
            self.assertEqual(metrics["equal_non_relocation_bytes"], 491)
            self.assertEqual(len(record["relocations"]), 17)

    def test_flipped_byte_is_rejected(self):
        for record in self.proof["records"]:
            size = record["end"] - record["start"]
            body = self.code[record["source_offset"]:record["source_offset"] + size]
            linked = bytearray(self.linked(record["start"], size))
            linked[10] ^= 1
            self.assertFalse(compare(body, bytes(linked), record["relocations"])["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
