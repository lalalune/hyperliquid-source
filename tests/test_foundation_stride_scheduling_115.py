"""Check the paired vector releases and their direct callers against node 115."""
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

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/stride-scheduling"


class StrideScheduling(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-stride-scheduling-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (5, 251))
        total = raw = nonfield = slots = skips = 0
        sites = set()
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
            for field in r["relocations"]:
                pos = field["offset"]
                self.assertEqual(src[pos:pos+4], bytes(4))
                self.assertEqual(s+pos+4+struct.unpack_from("<i", dst, pos)[0], 0x64df4a0)
                slots += 1
            for pos, target in r["skips"]:
                self.assertIn(dst[pos], (0x70, 0x73, 0x74, 0x7e))
                self.assertEqual(pos+2+dst[pos+1], target)
                skips += 1
            for call in r["calls"]:
                site = call["site"]
                sites.add(site)
                self.assertEqual(node[site+shift], 0xe8)
                self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
        self.assertEqual((total, raw, nonfield, slots, skips, len(sites)), (317, 282, 277, 10, 13, 15))

    def test_scheduler_controls(self):
        report = json.loads((PACKET / "records.json").read_bytes())
        controls = report["controls"]
        self.assertEqual(set(controls), {"Both", "Prefix", "Direct"})
        archive = (PACKET / "bodies.bin").read_bytes()
        for row in report["records"]:
            name = row["layout"]
            off = row["source_offset"]
            src = archive[off:off+row["end"]-row["start"]]
            if name == "Direct3":
                self.assertEqual(src.hex(), controls["Direct"]["level3_code"])
                continue
            self.assertEqual(controls[name]["ilp_sha256"], hashlib.sha256(src).hexdigest())
            default = bytes.fromhex(controls[name]["default_code"])
            self.assertEqual(len(default), len(src))
            self.assertFalse(compare(default, src, row["relocations"])["relocation_qualified"])
            self.assertEqual(len(controls[name]["moved_indices"]), 5)
            self.assertEqual(len(bytes.fromhex(controls[name]["level3_code"])),
                             len(src) if name == "Both" else len(src)-5)
