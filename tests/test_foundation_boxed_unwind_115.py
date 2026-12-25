"""Check the boxed cleanup paths and their direct callers against node 115."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import packet_row

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/boxed-unwind"


class BoxedUnwind(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-boxed-unwind-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (6, 124))
        total = raw = nonfield = slots = 0
        sites = set()
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            row = rows[s]
            self.assertEqual(row["end"], end)
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            off = row["source"]["offset"]
            src = archive[off:off+end-s]
            dst = node[s+shift:end+shift]
            self.assertEqual(hashlib.sha256(src).hexdigest(), row["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), row["target_body_sha256"])
            result = compare(src, dst, r["relocations"])
            self.assertEqual(result, r["comparison"])
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            total += len(dst)
            raw += result["raw_equal_bytes"]
            nonfield += result["equal_non_relocation_bytes"]
            for field, expected in zip((8, 31, 50, 58), r["edges"], strict=True):
                self.assertEqual(src[field:field+4], bytes(4))
                self.assertEqual(s+field+4+struct.unpack_from("<i", dst, field)[0], expected)
                slots += 1
            self.assertEqual(r["edges"][1:], [0x64df4a0, 0x64df4a0, 0x63f0a50])
            self.assertEqual(node[r["lsda"]:r["lsda"]+12], bytes.fromhex("ffff0108070523000c320000"))
            self.assertEqual(dst[35:38], bytes.fromhex("4989c6"))
            self.assertEqual(dst[13:17], dst[39:43])
            self.assertEqual(int.from_bytes(dst[13:17], "little"), 584 if r["calls"] else 64)
            for va in r["calls"]:
                sites.add(va)
                self.assertEqual(node[va+shift], 0xe8)
                self.assertEqual(va+5+struct.unpack_from("<i", node, va+shift+1)[0], s)
        self.assertEqual((total, raw, nonfield, slots, len(sites)), (372, 278, 276, 24, 4))
