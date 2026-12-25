"""Check the MessagePack integer writer and its direct callers against node 115."""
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

PACKET = ROOT / 'research/work-items/RE-002-i3929-rmp-signed-writer'


class RmpSignedWriter(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-rmp-signed-writer-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (1, 1115))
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
                self.assertEqual(dst[pos-1], 0xe8)
            self.assertEqual(s, 0x4e38270)
            self.assertEqual(row["component"], "foundation")
            self.assertEqual(r["edges"], [0x5b2c010, 0x57cde80, 0x57d03d0, 0x57d0470,
                                          0x57d06b0, 0x57d0a80] + [0x5963a10]*8)
            self.assertEqual([h["matched"] for h in r["context"]["helpers"]], [True]*2 + [False]*5)
            self.assertEqual([dst[n] for n in (98, 175, 268, 352)], [0xd0, 0xd1, 0xd2, 0xd3])
            for site in (0x4d7fafb, 0x5102630, 0x51a33cc):
                self.assertEqual(node[site+shift], 0xe8)
                self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
        self.assertEqual((total, raw, nonfield, slots), (1115, 1073, 1059, 14))
