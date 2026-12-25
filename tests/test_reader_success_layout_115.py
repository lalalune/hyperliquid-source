"""Check both reader cleanup paths."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-reader-success-layout'


class ReaderSuccessLayout(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-reader-success-layout-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (2, 360))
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
            callers = r["context"]["callers"]
            self.assertEqual(len(callers),2 if s==0x3f2e150 else 1)
            for c in callers:
                self.assertEqual(len(c["sites"]),2)
                self.assertEqual([pc for pc,d in c["direct"] if d==s],c["sites"])
                for pc,d in c["direct"]:
                    self.assertEqual(node[pc+shift],0xe8)
                    self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],d)
            if s==0x3f2e150:
                self.assertIn(bytes.fromhex("83f8020f94c3c1e303"),dst)
                self.assertIn(bytes.fromhex("488b741f38"),dst)
                self.assertIn(bytes.fromhex("488b741f60"),dst)
            else:
                self.assertEqual([r["edges"][j] for j in (1,2,7,9)],
                                 [0x3f418a0,0x3f403b0,0x3f403b0,0x64df4c0])
        self.assertEqual((total, raw, nonfield, slots), (360, 303, 296, 16))
