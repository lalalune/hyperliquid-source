"""Check the optional pair and ten cleanup calls against node 115."""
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

PACKET = ROOT / 'research/work-items/RE-001-i3906-optional-pair-cleanup'


class OptionalPairCleanup(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-optional-pair-cleanup-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (1, 89))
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
            self.assertEqual(s, 0x22fb520)
            self.assertEqual(row["dependency"], "rust-core")
            self.assertEqual(r["edges"], [0x64df4a0]*2)
            self.assertEqual(dst[34:36], bytes.fromhex("ff15"))
            self.assertEqual(dst[75:77], bytes.fromhex("ff25"))
            self.assertEqual([p["start"] for p in r["context"]["parents"]],
                             [0x22d02d0, 0x22d3e70, 0x22d4840, 0x22d5210, 0x22d6660])
            for p in r["context"]["parents"]:
                start = p["start"]
                self.assertEqual(node[p["lsda"]:p["lsda"]+7], bytes.fromhex("ff9ba80101a201"))
                self.assertEqual([a["landing"]-start for a in p["paths"]], [2400, 2203])
                self.assertEqual([a["call"]-start for a in p["paths"]], [2406, 2215])
                for a in p["paths"]:
                    site = a["call"]
                    self.assertEqual(node[site+shift], 0xe8)
                    self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
        self.assertEqual((total, raw, nonfield, slots), (89, 81, 81, 2))

    def test_controls(self):
        r, = json.loads((PACKET / "records.json").read_bytes())["records"]
        cow, pair = r["context"]["controls"]
        self.assertEqual(cow["sha256"], r["source_body_sha256"])
        self.assertEqual(cow["differences"], [])
        self.assertEqual(pair["differences"], [6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 25, 56, 65])
