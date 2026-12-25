"""Check tag-nine allocation sizes, caller slots and error destinations."""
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

PACKET = ROOT / 'research/work-items/RE-009-i3923-state-rmp-result'


class StateRmpResult(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-state-rmp-result-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (2, 272))
        total = raw = nonfield = slots = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            live = rows[s]
            self.assertEqual(live["end"], end)
            pkt_ev = str((PACKET / "records.json").relative_to(ROOT))
            row = live
            while row["evidence"] != pkt_ev and "prior_candidate" in row:
                row = row["prior_candidate"]
            self.assertEqual(row["evidence"], pkt_ev)
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            off = row["source"]["offset"]
            src = archive[off:off+end-s]
            dst = node[s+shift:end+shift]
            self.assertEqual(hashlib.sha256(src).hexdigest(), row["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), live["target_body_sha256"])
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
            self.assertEqual([d for pc,d in ctx["sites"]],[0x2850,0x88,0x88])
            for pc,d in [(pc,s) for pc,disp in ctx["sites"]]+[(ctx["direct"],r["edges"][0])]:
                self.assertEqual(node[pc+shift],0xe8)
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],d)
            table = r["edges"][1]
            self.assertEqual([table+d-s for d in struct.unpack_from("<7i",node,table)],
                             [57,57,101,101,101,73,73])
            self.assertEqual(dst.count(struct.pack("<I",10152)),2)
            self.assertIn(bytes.fromhex("83f809"),dst)
        self.assertEqual((total, raw, nonfield, slots), (272, 230, 224, 12))
