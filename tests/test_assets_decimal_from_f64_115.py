import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-008-node115-decimal-from-f64"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

START, END = 0x4303F20, 0x4304055


class AssetsDecimalFromF64115(unittest.TestCase):
    def test_body_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        doc = json.loads((PACKET / "records.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        rec, = doc["records"]
        self.assertEqual((rec["start"], rec["end"], rec["component"]), (START, END, "assets"))
        self.assertEqual(len(blob), END - START)
        off = text["offset"] + START - text["address"]
        native = node[off:off + END - START]
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(blob).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(blob, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], result["non_relocation_bytes"])
        self.assertEqual(result["non_relocation_bytes"], 293)
        bad = bytearray(blob)
        bad[0] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        self.assertEqual(len(rec["destinations"]), len(rec["relocations"]))
        self.assertEqual(sum("identified callee" in d for d in rec["destinations"]), 1)
        harness = dict((p, hashlib.sha256((PACKET / p).read_bytes()).hexdigest()) for p in doc["harness_sha256"])
        self.assertEqual(harness, doc["harness_sha256"])
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("PASS 1 windows, 309 B; 0 rejected"), 2)
        self.assertEqual(sum(1 for line in log.splitlines() if line.endswith(":") and len(line) == 8), 9)
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < END and w["end"] > START]
        self.assertEqual(hits, ["node115-assets-decimal-from-f64-4303f20"])


if __name__ == "__main__":
    unittest.main()
