"""Check the MessagePack tracker field and its direct caller against node 115."""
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

PACKET = ROOT / 'research/work-items/RE-007-i3920-tracker-bool-field'


class TrackerBoolField(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-tracker-bool-field-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (1, 267))
        total = raw = nonfield = slots = 0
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
            for field, expected in zip(r["relocations"], r["edges"], strict=True):
                pos = field["offset"]
                self.assertEqual(src[pos:pos+4], bytes(4))
                self.assertEqual(s+pos+4+struct.unpack_from("<i", dst, pos)[0], expected)
                slots += 1
            self.assertEqual(s, 0x4309810)
            self.assertEqual(row["component"], "dex-registry")
            self.assertEqual(r["edges"], [0x3d52310] + [0x43bd910]*3)
            self.assertEqual(dst[40:45].hex(), "42c60438a1")
            self.assertEqual(dst[86:89].hex(), "80c9c2")
            self.assertEqual(dst[18:20].hex(), "7439")
            site = 0x42081ca
            self.assertEqual(node[site+shift], 0xe8)
            self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
            self.assertEqual(node[site+shift-5:site+shift], bytes.fromhex("b901000000"))
            literal = 0x42081bd+struct.unpack_from("<i", node, 0x42081b9+shift)[0]
            self.assertEqual(node[literal:literal+1], b"c")
        self.assertEqual((total, raw, nonfield, slots), (267, 254, 251, 4))
