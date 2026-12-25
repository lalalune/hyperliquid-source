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

PACKET = ROOT / 'research/work-items/RE-005-i3912-tagged-vote-rmp'


class TaggedVoteRmp(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        rows = {w["start"]: packet_row(w, PACKET.relative_to(ROOT / "research/work-items"))
                for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-tagged-vote-rmp-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (18, 5708))
        total = raw = nonfield = slots = 0
        sites = set()
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            live = rows[s]
            self.assertEqual(live["end"], end)
            pkt_ev = str((PACKET / "records.json").relative_to(ROOT))
            row = live
            while row["evidence"] != pkt_ev and "prior_candidate" in row:
                row = row["prior_candidate"]
            self.assertEqual(row["evidence"], pkt_ev)
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            off = row["source"]["offset"]
            src = archive[off:off+end-s]
            dst = node[s+shift:end+shift]
            self.assertEqual(hashlib.sha256(src).hexdigest(), row["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), live["target_body_sha256"])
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
            if len(dst) == 320:
                ctx = r["context"]
                key = r["key"].encode()
                literal = r["edges"][2]
                self.assertEqual(node[literal:literal+dst[145]], key)
                self.assertEqual(r["edges"][3], ctx["writer"])
                self.assertTrue(ctx["value_match"])
                self.assertEqual(r["edges"][-3:], [0x64df4a0, 0x64df4a0, 0x63f0a50])
                site = ctx["call"]
                table = 0x7d7904
                self.assertEqual(table+struct.unpack_from("<i", node, table+4*ctx["index"])[0], ctx["arm"])
            else:
                self.assertEqual((s, r["key"], len(dst)), (0x41b19b0, "jj", 268))
                site = r["context"]["site"]
            sites.add(site)
            self.assertEqual(node[site+shift], 0xe8)
            self.assertEqual(site+5+struct.unpack_from("<i", node, site+shift+1)[0], s)
        self.assertEqual((total, raw, nonfield, slots, len(sites)), (5708, 5143, 5140, 142, 18))

    def test_exclusions(self):
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(len(report["attempts"]), 24)
        rejected = {a["key"] for a in report["attempts"] if not a["value_match"]}
        self.assertEqual(rejected, {"JJ", "Q", "YY", "l", "nnn", "qqq", "x"})
        self.assertFalse(rejected.intersection(r["key"] for r in report["records"]))
