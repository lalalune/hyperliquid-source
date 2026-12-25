"""Recheck six complete bodies and both 648-byte cleanup paths."""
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

PACKET = ROOT / 'research/work-items/RE-010-i3919-perp-row-iter'


class PerpRowIter(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-perp-row-iter-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (6, 2554))
        total = raw = nonfield = slots = 0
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
            for field, expected in zip(r["relocations"], r["edges"], strict=True):
                pos = field["offset"]
                self.assertEqual(src[pos:pos+4], bytes(4))
                self.assertEqual(s+pos+4+struct.unpack_from("<i", dst, pos)[0], expected)
                slots += 1
            slot = 0x64df4a0
            edges = {0x2c8e4d0:[0x24fd660,slot,0x2483810,slot,0x63f0a50],
                     0x5629d60:[0x5858630,slot,0x5251620,slot,0x63f0a50],
                     0x24fd660:[slot,slot],0x5858630:[slot,slot],
                     0x2483810:[0x2448e50,slot,0x2448e50],
                     0x5251620:[0x51dd330,slot,0x51dd330]}
            self.assertEqual(r["edges"],edges[s])
            if len(edges[s])<5:
                self.assertIn(struct.pack("<I",648),dst)
            else:
                for caller,pc,disp in r["context"]["sites"]:
                    self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],s)
                    self.assertEqual(struct.unpack_from("<I",node,pc+shift-4)[0],disp)
        self.assertEqual((total, raw, nonfield, slots), (2554, 2480, 2474, 20))
