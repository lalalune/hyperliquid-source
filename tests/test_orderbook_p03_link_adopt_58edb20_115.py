import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-link-adopt-58edb20"
sys.path.insert(0, str(REPO / "tools"))
from packet_files import packet_row  # noqa: E402
import byte_progress
import elf_index

IDS = {0x58EDB20: "node115-fp-orderbook-p03-adopt-58edb20", 0x58EE320: "node115-fp-orderbook-p03-adopt-58ee320",
       0x58F87F0: "node115-fp-orderbook-p03-link-58f87f0", 0x58F8D30: "node115-fp-orderbook-p03-link-58f8d30"}
TARGET = {0x58EDB20: (2033, 465), 0x58EE320: (2033, 465), 0x58F87F0: (1342, 313), 0x58F8D30: (1342, 313)}
BUILT = {0x58EDB20: (2055, 398), 0x58EE320: (2055, 398), 0x58F87F0: (1329, 234), 0x58F8D30: (1329, 234)}


def registry():
    """Registry rows by id. The equal windows of RE-006-node115-book-links-relink replaced the rows of this packet and keep
    them as their prior_candidate."""
    rows = {}
    for w in byte_progress.load_registry(REPO)["windows"]:
        w = packet_row(w, PACKET.name) if w["target"] == "node115" and w["start"] in IDS else w
        rows[w["id"]] = w
    return rows


class LinkAdopt115(unittest.TestCase):
    def test_partial_bodies_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        windows = registry()
        self.assertEqual(sorted(r["start"] for r in data["records"]), sorted(IDS))
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(len(native), TARGET[rec["start"]][0])
            self.assertEqual(len(body), BUILT[rec["start"]][0])
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0x78", "0x78"))
            masked = rec["instruction_alignment"]["registers_masked"]
            self.assertEqual((masked["target_instructions"], masked["equal_instructions"]), (TARGET[rec["start"]][1], BUILT[rec["start"]][1]))
            if rec["start"] in (0x58EDB20, 0x58EE320):
                continue  # superseded by adopt.json; kept in compiled.json as the opt-level 3 negative
            w = windows[IDS[rec["start"]]]
            self.assertEqual((w["start"], w["end"], w["comparison_mode"], w["component"]),
                             (rec["start"], rec["end"], "extent-mismatch", "orderbook"))
            self.assertEqual((w["source"]["length"], w["source"]["body_sha256"]),
                             (len(body), rec["source_body_sha256"]))
            hits = [i for i, x in windows.items() if x.get("target") == "node115"
                    and x["start"] < rec["end"] and x["end"] > rec["start"]]
            self.assertEqual(hits, [IDS[rec["start"]]])

    def test_adopt_equal_extent(self):
        data = json.loads((PACKET / "adopt.json").read_text())
        blob = (PACKET / "adopt.bin").read_bytes()
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        rows = {w["start"]: w for w in registry().values() if w["id"] in IDS.values()}
        self.assertEqual([r["start"] for r in data["records"]], [0x58EDB20, 0x58EE320])
        for rec in data["records"]:
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (2033, rec["source_body_sha256"]))
            row = rows[rec["start"]]
            self.assertEqual((row["id"], row["comparison_mode"], row["component"]),
                             (IDS[rec["start"]], "offset-aligned", "orderbook"))
            # Ten bytes differ, so this is an equal extent and not a match.
            off = text["offset"] + rec["start"] - text["address"]
            got = byte_progress.compare(body, node[off:off + 2033], rec["relocations"])
            self.assertFalse(got["relocation_qualified"])
            self.assertEqual(got["non_relocation_difference_offsets"], rec["differing_unmasked_offsets"])
            self.assertEqual(row["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(len(rec["differing_unmasked_offsets"]), 10)

    def test_corruption_control(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "adopt.py"), "--corrupt"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("31504 single-bit flips outside relocation fields, all detected", run.stdout)


if __name__ == "__main__":
    unittest.main()
