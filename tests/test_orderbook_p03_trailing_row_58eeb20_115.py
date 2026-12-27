import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-trailing-row-58eeb20"
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tests"))
import byte_progress
import elf_index
from replaced_rows import packet_rows

IDS = {0x58EEB20: "node115-fp-orderbook-p03-trailing-row-58eeb20"}
TARGET = {0x58EEB20: (1889, 387)}
BUILT = {0x58EEB20: (1889, 367)}


class TrailingRow115(unittest.TestCase):
    def test_partial_bodies_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        windows = {w["id"]: w for w in byte_progress.load_registry(REPO)["windows"]}
        self.assertEqual(sorted(r["start"] for r in data["records"]), sorted(IDS))
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(len(native), TARGET[rec["start"]][0])
            self.assertEqual(len(body), BUILT[rec["start"]][0])
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0xd8", "0xd8"))
            masked = rec["instruction_alignment"]["registers_masked"]
            self.assertEqual((masked["target_instructions"], masked["equal_instructions"]), (TARGET[rec["start"]][1], BUILT[rec["start"]][1]))
            # a later packet registers a matching body and keeps this row as prior candidate
            w, = packet_rows(REPO, [windows[IDS[rec["start"]]]], PACKET.name)
            self.assertEqual((w["start"], w["end"], w.get("comparison_mode"), w["component"]),
                             (rec["start"], rec["end"], None, "orderbook"))
            self.assertIn("unmatched same-extent candidate", w["label"])
            self.assertEqual(sum(x == y for x, y in zip(body, native)), 1459)
            self.assertEqual((w["source"]["length"], w["source"]["body_sha256"]),
                             (len(body), rec["source_body_sha256"]))
            hits = [i for i, x in windows.items() if x.get("target") == "node115"
                    and x["start"] < rec["end"] and x["end"] > rec["start"]]
            self.assertEqual(hits, [IDS[rec["start"]]])


if __name__ == "__main__":
    unittest.main()
