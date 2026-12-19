import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-foundation-state-writer-inline-values"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

STARTS = {"unit_writer": 0x50DE300, "enum_writer": 0x50DDCC0}


class FoundationStateWriterInlineValues115(unittest.TestCase):
    def test_bodies_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(blob), 536 + 840)
        self.assertEqual({r["role"]: r["start"] for r in data["records"]}, STARTS)
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"], hex(rec["start"]))
            self.assertEqual(result["equal_non_relocation_bytes"], result["non_relocation_bytes"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual(len(rec["links"]), len(rec["relocations"]))
            self.assertTrue(all("binding" in link for link in rec["links"]))
            self.assertEqual([s["caller_location"]["file"] for s in rec["call_sites"]], ["base/src/curl.rs"])
        enum, = [r for r in data["records"] if r["role"] == "enum_writer"]
        self.assertEqual(sorted(l["rodata"] for l in enum["links"] if "rodata" in l),
                         ["  ", "hb", "hbm", "lrch", "rmp", "vs"])
        self.assertEqual(data["census"], {"unit_writer": ["0x50de300"], "enum_writer": ["0x50ddcc0"]})
        self.assertEqual(len(data["controls"]), 3)
        for row in data["controls"]:
            self.assertFalse(row["qualified"]["0x50ddcc0"], row["control"])
        self.assertTrue(any(not row["qualified"]["0x50de300"] for row in data["controls"]))
        windows = byte_progress.load_registry(REPO)["windows"]
        for start in STARTS.values():
            rec, = [r for r in data["records"] if r["start"] == start]
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-foundation-state-writer-%x" % start])


if __name__ == "__main__":
    unittest.main()
