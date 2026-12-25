"""Check both element loops and the shared payload targets."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-rmp-row-projections'


class RmpRowProjections(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-rmp-row-projections-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (12, 3254))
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
            self.assertEqual(r["edges"].count(ctx["child"]),2)
            self.assertEqual(r["edges"][4],ctx["child"])
            self.assertEqual(r["edges"][1 if ctx["prefix"] else 2],0x3025e80)
            self.assertEqual(r["edges"][-2:],[0x63f0a50,0x64df4c0])
            table = ctx["table"]
            targets = [table+d-s for d in struct.unpack_from("<7i",node,table)]
            self.assertEqual(targets,ctx["table_offsets"])
            self.assertTrue(all(0<=v<len(dst) for v in targets))
        for stride in (328,352):
            entries = [r["context"] for r in report["records"] if r["context"]["stride"]==stride]
            self.assertEqual(len(entries),2)
            for child in {c["child"] for c in entries}:
                self.assertEqual(sorted(c["prefix"] for c in entries if c["child"]==child),
                                 [0,24 if stride==328 else 32])
        self.assertEqual((total, raw, nonfield, slots), (3254, 2909, 2870, 96))
