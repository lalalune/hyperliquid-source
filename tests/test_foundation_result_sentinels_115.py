"""Check the result drops and their direct callers against node 115."""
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

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/result-sentinels"


class ResultSentinels(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-result-sentinels-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (5, 146))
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
            self.assertEqual(dst[45:47], bytes.fromhex("0f85"))
            self.assertEqual(dst[-6:-4], bytes.fromhex("ff25"))
            self.assertEqual(s+51+struct.unpack_from("<i", dst, 47)[0], r["child"])
            self.assertEqual(end+struct.unpack_from("<i", dst, len(dst)-4)[0], 0x64df4a0)
            for site in r["calls"]:
                va = site["site"]
                sites.add(va)
                self.assertEqual(node[va+shift], 0xe8)
                self.assertEqual(va+5+struct.unpack_from("<i", node, va+shift+1)[0], s)
            for field in r["relocations"]:
                offset = field["offset"]
                self.assertEqual(src[offset:offset+4], bytes(4))
                slots += 1
        self.assertEqual((total, raw, nonfield, slots, len(sites)), (368, 337, 328, 10, 14))
        self.assertEqual([r["child"] for r in report["records"]],
                         [0x2c85af0, 0x2c85af0, 0x5622a70, 0x5622a70, 0x5946950])
        self.assertEqual(len(bytes.fromhex(report["controls"]["single"])), 55)
        self.assertEqual(report["controls"]["extra"], hashlib.sha256(archive[:74]).hexdigest())
