"""Recheck tag words and all direct reader edges."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-vote-reader-tags'


class VoteReaderTags(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-vote-reader-tags-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (3, 422))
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
            self.assertEqual(struct.unpack_from("<I",dst,6)[0],134 if s==0x3f35760 else 135)
            self.assertEqual(len(ctx["sites"]),4 if s==0x3f351d0 else 2)
            for pc,disp in ctx["sites"]:
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],s)
                self.assertEqual(struct.unpack_from("<I",node,pc+shift-4)[0],disp)
            for pc,d in ctx["direct"]:
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],d)
            self.assertIn(0x3f38b20,r["edges"])
            self.assertEqual(r["edges"].count(0x3f29320),2 if ctx["tag"]==134 else 0)
        self.assertEqual((total, raw, nonfield, slots), (422, 342, 334, 22))
