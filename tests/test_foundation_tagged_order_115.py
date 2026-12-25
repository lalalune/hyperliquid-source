"""Check the tagged buffer releases and their direct callers against node 115."""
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

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/tagged-order"


class TaggedOrder(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-tagged-order-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (6, 367))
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
        self.assertEqual((total, raw, nonfield, slots, skips, len(sites)), (574, 521, 518, 14, 28, 16))

    def test_layout_and_guards(self):
        report = json.loads((PACKET / "records.json").read_bytes())
        controls = report["controls"]
        self.assertEqual(set(controls), {"Rows", "Late6", "Late7"})
        for key, values in controls.items():
            before, after = [bytes.fromhex(values[x]) for x in ("implicit", "checked")]
            self.assertEqual((len(before), len(after)), (112, 107) if key == "Rows" else (95, 80))
        archive = (PACKET / "bodies.bin").read_bytes()
        for row in report["records"]:
            key = row["layout"].replace("Checked", "Late")
            start = row["source_offset"]
            body = archive[start:start+row["end"]-row["start"]]
            self.assertEqual(body.hex(), controls[key]["checked" if row["checked"] else "implicit"])
            if key != "Rows":
                self.assertEqual(row["skips"][:2], [[14, 46], [16, 46]])
                self.assertEqual(body[43:46], bytes.fromhex("4889df"))
                self.assertEqual(body[46:50], bytes([0x83, 0x7f, 48 if key == "Late6" else 56, 2]))
