"""Check the five destinations and every paired caller displacement."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-reader-buffer-pairs'


class ReaderBufferPairs(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-reader-buffer-pairs-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (5, 528))
        total = raw = nonfield = slots = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            row = rows[s]
            orig = row
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual(row["end"], end)
            self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])
            off = orig["source"]["offset"]
            src = archive[off:off+end-s]
            dst = node[s+shift:end+shift]
            self.assertEqual(hashlib.sha256(src).hexdigest(), orig["source"]["body_sha256"])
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
            slot = 0x64df4a0
            self.assertEqual(r["edges"],[slot,slot,0x3f38b20,slot,slot,0x63f0a50])
            self.assertEqual(len(ctx["callers"]),2)
            self.assertEqual(len(ctx["offsets"]),2 if s==0x3f2dcd0 else 4)
            for caller in ctx["callers"]:
                for rel,disp in zip(ctx["offsets"],ctx["stack"],strict=True):
                    pc = caller+rel
                    self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],s)
                    self.assertEqual(struct.unpack_from("<I",node,pc+shift-4)[0],disp)
        self.assertEqual((total, raw, nonfield, slots), (878, 765, 758, 30))
