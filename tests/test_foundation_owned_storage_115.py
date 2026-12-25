"""Check the three Rust storage drops and its direct callers against node 115."""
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

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/owned-storage"


class OwnedStorage(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-owned-storage-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (8, 214))
        total = raw = nonfield = slots = skips = 0
        sites = set()
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            row = rows[s]
            orig = row
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual(row["end"], end)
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
            for field in r["relocations"]:
                pos = field["offset"]
                self.assertEqual(src[pos:pos+4], bytes(4))
                self.assertEqual(s+pos+4+struct.unpack_from("<i", dst, pos)[0], 0x64df4a0)
                slots += 1
            for pos, target in r["skips"]:
                self.assertEqual(dst[pos], 0x74)
                self.assertEqual(pos+2+dst[pos+1], target)
                skips += 1
            for call in r["calls"]:
                site = call["site"]
                sites.add(site)
                self.assertEqual(node[site+shift], 0xe8)
                self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
        self.assertEqual((total, raw, nonfield, slots, skips, len(sites)), (532, 465, 460, 18, 28, 25))

    def test_field_order_controls(self):
        report = json.loads((PACKET / "records.json").read_bytes())
        controls = report["controls"]
        self.assertEqual({k: v["swap_offsets"] for k, v in controls.items()},
                         {"Mixed": [7], "Twins": [15, 45], "Triple": [15, 45, 75]})
        for r in report["records"]:
            control = controls[r["layout"]]
            self.assertNotEqual(control["swapped_sha256"], r["source_body_sha256"])
            self.assertEqual(control["ordinary_sha256"] == r["source_body_sha256"],
                             r["layout"] != "Mixed")
