"""Check the unplaced Rust value drop and its direct callers against node 115."""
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

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/weak-values"


class WeakValues(unittest.TestCase):
    def test_unplaced_release(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        src = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-weak-value-")}
        self.assertEqual(sorted(rows), [0x15bc370, 0x16b7ad0, 0x2aa8830])
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual(len(src), 31)
        self.assertEqual(src[-7:], bytes.fromhex("ff2500000000c3"))
        for i, record in enumerate(report["records"]):
            start = record["start"]
            row = rows[start]
            self.assertEqual(row["end"], start+31)
            orig = row
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], hashlib.sha256(src).hexdigest())
            self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])
            dst = node[start+shift:start+shift+31]
            self.assertEqual(hashlib.sha256(dst).hexdigest(), row["target_body_sha256"])
            result = compare(src, dst, record["relocations"])
            self.assertEqual(result, record["comparison"])
            self.assertEqual(result["raw_difference_offsets"], [26, 27, 28, 29])
            self.assertTrue(result["relocation_qualified"])
            self.assertEqual(start+30+struct.unpack_from("<i", dst, 26)[0], 0x64df4a0)
            self.assertEqual(len(record["calls"]), (5, 5, 7)[i])
            for call in record["calls"]:
                site = call["site"]
                self.assertEqual(node[site+shift], 0xe8)
                self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], start)
            for control in report["controls"].values():
                alt = bytes.fromhex(control["code"])
                if len(alt) == len(dst):
                    self.assertEqual(compare(alt, dst, control["relocations"])
                                     ["non_relocation_difference_offsets"], [18])
