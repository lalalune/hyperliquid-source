"""Cross-check individual snapshot value writers, including wrong-shape collectors."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-abci-map-value-writers"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import elf_index


class MapValueWriters(unittest.TestCase):
    def test_registered_calls(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        data = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        self.assertEqual(data["target_sha256"], hashlib.sha256(node).hexdigest())
        self.assertEqual(data["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text, = [s for s in elf_index.sections(node) if s["name"] == ".text"]
        blob = (PACKET / "bodies.bin").read_bytes()
        windows = byte_progress.load_registry(ROOT)["windows"]
        self.assertEqual(len(blob), 1136)
        self.assertEqual([r["start"] for r in data["records"]],
                         [0x4da94e0, 0x4da9cc0, 0x4da9f80, 0x4daa060, 0x4daa150])
        for r in data["records"]:
            start, end = r["start"], r["end"]
            w, = [w for w in windows if w["target"] == "node115" and w["start"] < end and w["end"] > start]
            owner = {0x4daa060: "fees", 0x4da94e0: "risk", 0x4da9cc0: "risk"}.get(start, "abci")   # moved by abci_moves.py
            self.assertEqual((w["start"], w["end"], w["component"]), (start, end, owner))
            pos = start - text["address"] + text["offset"]
            native = node[pos:pos + end-start]
            off = r["source_offset"]
            source = blob[off:off + end-start]
            rel, = r["relocations"]
            self.assertEqual(byte_progress.compare(source, native, [rel]), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertFalse(r["comparison"]["raw_equal"])
            site = rel["offset"]
            self.assertEqual(native[site-1], 0xe8)
            base = start + site + 4
            self.assertEqual(hex(base + struct.unpack_from("<i", native, site)[0]), r["layout"]["collector"])
            # Every other writer is a wrong-stride negative even where lengths agree.
            for other in data["records"]:
                if other == r:
                    continue
                at = other["source_offset"]
                wrong = blob[at:at + other["end"] - other["start"]]
                self.assertFalse(len(wrong) == len(native) and
                                 byte_progress.compare(wrong, native, other["relocations"])["relocation_qualified"])
