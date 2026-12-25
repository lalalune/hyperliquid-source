"""Check conditional branches, caller sites and table entries."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-rmp-result-dispatch'


class RmpResultDispatch(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-rmp-result-dispatch-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (8, 552))
        total = raw = nonfield = slots = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            row = rows[s]
            # The later relocation packets retain this packet's compiler record.
            while "prior_candidate" in row and ROOT / row["evidence"] != PACKET / "records.json":
                prior = row["prior_candidate"]
                for field in ("id", "start", "end", "target", "target_body_sha256"):
                    self.assertEqual(row[field], prior[field])
                row = prior
            self.assertEqual(ROOT / row["evidence"], PACKET / "records.json")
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
            success,table,io,slot = r["edges"]
            self.assertEqual((io,slot),(0x189e140 if s<0x2000000 else 0x48722a0,0x64df4a0))
            self.assertEqual(dst[6:8],bytes.fromhex("0f81" if s in (0x188bb30,0x188bb80,0x4860460,0x48604b0) else "0f85"))
            self.assertEqual(s+12+struct.unpack_from("<i",dst,8)[0],success)
            self.assertEqual(len(ctx["sites"]),3)
            for pc,d in [(pc,s) for pc,disp in ctx["sites"]]+[(pc,success) for pc in ctx["direct"]]:
                self.assertEqual(node[pc+shift],0xe8)
                self.assertEqual(pc+5+struct.unpack_from("<i",node,pc+shift+1)[0],d)
            targets = [table+d-s for d in struct.unpack_from("<7i",node,table)]
            self.assertEqual(targets,ctx["table_offsets"])
            self.assertEqual(targets,[38,38,68,68,68,47,47])
            self.assertEqual(dst[68],0xc3)
        self.assertEqual((total, raw, nonfield, slots), (552, 436, 424, 32))
