import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-user-sweep-591a800"
NEW = REPO / "research/work-items/RE-006-i3915-callers"
<<<<<<< HEAD
sys.path.insert(0, str(REPO / "tools"))
from packet_files import packet_row  # noqa: E402
=======
sys.path[:0] = [str(REPO / "tools"), str(REPO / "tests")]
>>>>>>> origin/main
import byte_progress
from replaced_rows import packet_rows
import elf_index

IDS = {0x591A800: "node115-fp-orderbook-p03-user-sweep-591a800",
       0x591AD20: "node115-fp-orderbook-p03-user-sweep-591ad20"}


class UserSweep115(unittest.TestCase):
    def test_partial_bodies_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        windows = {w["id"]: w for w in byte_progress.load_registry(REPO)["windows"]}
        previous = {w["id"]: w for w in json.loads((NEW / "previous.json").read_bytes())["windows"]}
        replacements = json.loads((NEW / "replacements.json").read_bytes())["windows"]
        records = json.loads((NEW / "records.json").read_bytes())["records"]
        unplaced = (NEW / "bodies.bin").read_bytes()
        self.assertEqual(set(previous), set(IDS.values()))
        self.assertEqual([w["id"] for w in replacements], list(IDS.values()))
        self.assertEqual([r["start"] for r in records], list(IDS))
        self.assertEqual(sorted(r["start"] for r in data["records"]), sorted(IDS))
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(len(native), 1311)
            self.assertEqual(len(body), 1203)
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0x378", "0x358"))
            masked = rec["instruction_alignment"]["registers_masked"]
            self.assertEqual((masked["target_instructions"], masked["equal_instructions"]), (289, 156))
            w = previous[IDS[rec["start"]]]
            self.assertEqual((w["start"], w["end"], w["comparison_mode"], w["component"]),
                             (rec["start"], rec["end"], "extent-mismatch", "orderbook"))
            self.assertEqual((w["source"]["length"], w["source"]["body_sha256"]),
                             (len(body), rec["source_body_sha256"]))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            self.assertEqual(REPO / w["source"]["path"], PACKET / "bodies.bin")
            i = list(IDS).index(rec["start"])
<<<<<<< HEAD
            live = packet_row(windows[w["id"]], NEW.name)
=======
            live, = packet_rows(REPO, [windows[w["id"]]], NEW.name)
>>>>>>> origin/main
            self.assertEqual(live, replacements[i])
            self.assertEqual((live["start"], live["end"], live["component"]),
                             (rec["start"], rec["end"], "orderbook"))
            self.assertEqual(live["target_body_sha256"], rec["target_body_sha256"])
            self.assertNotIn("comparison_mode", live)
            source = live["source"]
            self.assertEqual(REPO / source["path"], NEW / "bodies.bin")
            self.assertEqual(source["length"], len(native))
            data = unplaced[source["offset"]:source["offset"] + source["length"]]
            self.assertEqual(hashlib.sha256(data).hexdigest(), source["body_sha256"])
            self.assertEqual(live["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(REPO / live["relocations"]["path"], NEW / "records.json")
            record = records[i]
            self.assertEqual(record["source_body_sha256"], source["body_sha256"])
            fields = record["relocations"]
            self.assertEqual(len(fields), 13)
            stats = byte_progress.compare(native, data, fields)
            self.assertEqual(stats, record["comparison"])
            self.assertEqual(stats["equal_non_relocation_bytes"], 1259)
            self.assertTrue(stats["relocation_qualified"])
            placed = bytearray(data)
            for field, dest in zip(fields, record["destinations"], strict=True):
                self.assertEqual((field["width"], field["addend"]), (4, -4))
                off = field["offset"]
                value = dest - (rec["start"] + off + 4)
                placed[off:off + 4] = value.to_bytes(4, "little", signed=True)
            self.assertEqual(placed, native)
            self.assertEqual(hashlib.sha256(placed).hexdigest(), record["placed_sha256"])
            hits = [i for i, x in windows.items() if x.get("target") == "node115"
                    and x["start"] < rec["end"] and x["end"] > rec["start"]]
            self.assertEqual(hits, [IDS[rec["start"]]])


if __name__ == "__main__":
    unittest.main()
