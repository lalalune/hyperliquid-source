"""Check the MessagePack byte entries and their direct callers against node 115."""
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

PACKET = ROOT / 'research/work-items/RE-005-i3912-rmp-byte-entries'


class RmpByteEntries(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-rmp-byte-entries-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (3, 804))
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
            for field, expected in zip(r["relocations"], r["edges"], strict=True):
                pos = field["offset"]
                self.assertEqual(src[pos:pos+4], bytes(4))
                self.assertEqual(s+pos+4+struct.unpack_from("<i", dst, pos)[0], expected)
                slots += 1
            ctx = r["context"]
            site = ctx["site"]
            self.assertEqual(node[site+shift], 232)
            self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
            sites.add(site)
            self.assertEqual(row["component"], "foundation")
            self.assertEqual(row["dependency"], "vendored-crates")
            self.assertEqual(len(set(r["edges"][:4])), 2 if r["key"] == "owned" else 4)
        self.assertEqual(sites, {0x2618396, 0x51302b6, 0x2618039})
        self.assertEqual((total, raw, nonfield, slots), (804, 744, 732, 18))

    def test_reuse(self):
        report = json.loads((PACKET / "records.json").read_bytes())
        attempts = {r["start"]: r for r in report["attempts"]}
        self.assertEqual({s for s, a in attempts.items() if a["accepted"]},
                         {0x227fec0, 0x530b290, 0x22840b0})
        self.assertEqual([f["result"] for f in attempts[0x530b290]["reuse"]],
                         ["displacement-only"] * 4)
        self.assertEqual([f["offset"] for f in attempts[0x530fbd0]["reuse"]
                          if f["result"] == "fde-size-differs"], [48, 129])
