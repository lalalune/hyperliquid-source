"""Check both reset writes and the three caller displacements."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-smallmap-reset'


class SmallMapReset(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-smallmap-reset-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (2, 196))
        total = raw = nonfield = slots = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            row = rows[s]
            self.assertEqual(row["end"], end)
            orig = row
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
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
            tree = {0x2db0a10:0x2474870,0x4dc08e0:0x5246ec0}[s]
            self.assertEqual(r["edges"],[tree,0x64df4a0,0x63f0a50])
            reset = bytes.fromhex("48c7030000000048c74308040000000f57c00f114310")
            for p in (44,68):
                self.assertEqual(dst[p:p+22],reset)
            for caller,pc,disp in r["context"]["sites"]:
                self.assertEqual(node[pc+shift],0xe8)
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],s)
                self.assertEqual(struct.unpack_from("<I",node,pc+shift-7)[0],disp)
        self.assertEqual((total, raw, nonfield, slots), (196, 173, 172, 6))
