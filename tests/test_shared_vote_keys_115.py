"""Check the tagged vote writers and their direct callers against node 115."""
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

PACKET = ROOT / 'research/work-items/RE-005-i3912-shared-vote-keys'


class SharedVoteKeys(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-shared-vote-keys-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (3, 975))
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
            keys = r["key"].split("/")
            self.assertEqual(dst[146], len(keys[0]))
            for idx, start, literal, key in zip(ctx["indices"], ctx["starts"], ctx["literals"], keys, strict=True):
                sites.add(idx)
                table = 0x7d7904
                self.assertEqual(table+struct.unpack_from("<i", node, table+4*idx)[0], start)
                self.assertEqual(node[literal:literal+len(key)], key.encode())
                self.assertEqual(start+11+struct.unpack_from("<i", node, start+shift+7)[0], literal)
            jump = ctx["starts"][1]+11
            self.assertEqual(jump+5+struct.unpack_from("<i", node, jump+shift+1)[0], ctx["join"])
            site = ctx["site"]
            self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
        self.assertEqual(sites, {102, 109, 71, 70, 12, 14})
        self.assertEqual((total, raw, nonfield, slots), (975, 891, 891, 21))
