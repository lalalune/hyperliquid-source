"""Check the cleanup after the indirect call."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-rmp-callback-unwind'


class RmpCallbackUnwind(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-rmp-callback-unwind-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (1, 166))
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
            ctx = r["context"]
            self.assertEqual(len(ctx["sites"]),3)
            for pc in ctx["sites"]:
                self.assertEqual(node[pc+shift],0xe8)
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],s)
            self.assertEqual(r["edges"][1:], [0x3025e80,0x3025f60,0x64df4a0,0x3025f60,0x63f0a50,0x64df4c0])
            self.assertEqual(ctx["back"],800)
            self.assertEqual(dst.count(bytes.fromhex("4881c720030000")),2)
            self.assertEqual(node[0x297a70:0x297a8d],bytes.fromhex("ff9b1d01180046000046068601004c470000930105a0010198010e0000"))
            table = ctx["table"]
            targets = [table+d-s for d in struct.unpack_from("<7i",node,table)]
            self.assertEqual(targets,ctx["table_offsets"])
            self.assertTrue(all(0<=v<len(dst) for v in targets))
        self.assertEqual((total, raw, nonfield, slots), (166, 141, 138, 7))
