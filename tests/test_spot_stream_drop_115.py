"""Trace both landing pads to the outer stream destructor."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections

PACKET = ROOT / 'research/work-items/RE-004-i3908-spot-stream-drop'


class SpotStreamDrop(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-spot-stream-drop-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (1, 105))
        total = raw = nonfield = slots = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            live_row = rows[s]
            self.assertEqual(live_row["end"], end)
            dst = node[s+shift:end+shift]
            self.assertEqual(hashlib.sha256(dst).hexdigest(), live_row["target_body_sha256"])
            row = unfilled(live_row, DEPENDENCY_WAVES)
            while row["relocations"]["path"] != str((PACKET / "records.json").relative_to(ROOT)) and "prior_candidate" in row:
                row = row["prior_candidate"]
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            off = row["source"]["offset"]
            src = archive[off:off+end-s]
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
            self.assertEqual(s,0x22fe930)
            self.assertEqual(r["edges"],[0x64df4a0]+[0x2313440]*3+[0x63f0a50,0x64df4c0])
            self.assertEqual(dst.count(struct.pack("<I",344)),2)
            for pc in (0x235991c,0x2359933):
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],s)
        self.assertEqual((total, raw, nonfield, slots), (105, 84, 81, 6))
