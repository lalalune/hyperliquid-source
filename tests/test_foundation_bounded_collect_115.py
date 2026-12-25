"""Check the bounded collections and their direct callers against node 115."""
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

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/bounded-collect"


class BoundedCollect(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-bounded-collect-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (2, 136))
        total = raw = nonfield = slots = 0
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
            for site in r["calls"]:
                va = site["site"]
                sites.add(va)
                self.assertEqual(node[va+shift], 0xe8)
                self.assertEqual(va+5+struct.unpack_from("<i", node, va+shift+1)[0], s)
            self.assertEqual(dst[114:116], bytes.fromhex("74f0"))
            self.assertEqual(dst[100:102], dst[134:])
            self.assertEqual(src[127:131], bytes(4))
            self.assertEqual(s+131+struct.unpack_from("<i", dst, 127)[0], 0x64df4a0)
            slots += 1
            baseline = bytes.fromhex(report["controls"]["default"])
            self.assertEqual(compare(baseline, dst, r["relocations"])["non_relocation_difference_offsets"], [115])
        self.assertEqual((total, raw, nonfield, slots, len(sites)), (272, 264, 264, 2, 3))
