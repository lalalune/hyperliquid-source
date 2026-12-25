import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-modify-58f9270"
sys.path[:0] = [str(REPO / "tools"), str(REPO / "tests")]
import byte_progress
import elf_index
from replaced_rows import ReplacedRows

IDS = {0x58F9270: "node115-fp-orderbook-p03-modify-58f9270",
       0x58F9900: "node115-fp-orderbook-p03-modify-58f9900"}
BUILT = {0x58F9270: (1688, 394), 0x58F9900: (1685, 391)}


class Modify115(unittest.TestCase):
    def test_partial_bodies_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        # Later equal/relocation-qualified replacements keep these rows in prior_candidate.
        reg = byte_progress.load_registry(REPO)
        rr = ReplacedRows(REPO, reg)
        prefix = f"research/work-items/{PACKET.name}/"
        windows = {}
        for w in reg["windows"]:
            if w["start"] in IDS:
                w = rr.pinned(w, lambda r: r["evidence"].startswith(prefix),
                              same=("target", "start", "end", "target_body_sha256", "component"))
            windows[w["id"]] = w
        self.assertEqual(sorted(r["start"] for r in data["records"]), sorted(IDS))
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(len(native), 1672)
            self.assertEqual(len(body), BUILT[rec["start"]][0])
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0x88", "0x88"))
            masked = rec["instruction_alignment"]["registers_masked"]
            self.assertEqual((masked["target_instructions"], masked["equal_instructions"]), (398, BUILT[rec["start"]][1]))
            w = windows[IDS[rec["start"]]]
            self.assertEqual((w["start"], w["end"], w["comparison_mode"], w["component"]),
                             (rec["start"], rec["end"], "extent-mismatch", "orderbook"))
            self.assertEqual((w["source"]["length"], w["source"]["body_sha256"]),
                             (len(body), rec["source_body_sha256"]))
            for pos in range(len(body)):  # single-bit corruption control
                bad = bytearray(body)
                bad[pos] ^= 1 << pos % 8
                self.assertNotEqual(hashlib.sha256(bad).hexdigest(), rec["source_body_sha256"])
            hits = [i for i, x in windows.items() if x.get("target") == "node115"
                    and x["start"] < rec["end"] and x["end"] > rec["start"]]
            self.assertEqual(hits, [IDS[rec["start"]]])


if __name__ == "__main__":
    unittest.main()
