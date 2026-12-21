"""Replay the archive's type-specific calls and reject wrong placements."""
import copy
import hashlib
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-archive-lines'
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / "tools"))
import audit
import byte_progress
import sites
from roles import (BLOCK, CLOSE, DAILY, INDEX, KEY, LOOKUP, PAIR, RECORD, ROLLING,
                   WINDOWS, r)


class ArchiveLines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = audit.static()
        cls.data = (PACKET / "bodies.bin").read_bytes()
        cls.rows = {row["start"]:row for row in cls.doc["records"]}
        cls.old = {row["start"]:row for row in cls.doc["writers"]}

    def raw(self, a):
        row = self.rows[a]
        pos = row["source_offset"]
        return self.data[pos:pos+row["end"]-a]

    def test_whole_sections(self):
        self.assertEqual(len(self.data), 5268)
        self.assertEqual(len(self.rows),15)
        self.assertEqual(set(self.old),WINDOWS)
        self.assertEqual(len(self.doc["anchors"]),14)
        graph = self.doc["graph"]
        self.assertEqual((len(graph),sum(v[1] for v in graph),sum(v[2] for v in graph)),(26,9218,226))
        for name,expected in (("writers",(4909,4877,4869,40)),("records",(6699,6093,6035,664))):
            stats = [w["comparison"] for w in self.doc[name]]
            self.assertTrue(all(v["relocation_qualified"] and not v["raw_equal"] for v in stats))
            self.assertEqual(tuple(sum(v[k] for v in stats) for k in (
                "bytes","raw_equal_bytes","equal_non_relocation_bytes","relocation_bytes")),expected)
        self.assertEqual([r["source_length"] for r in self.doc["controls"]["ordinary_alias"]],[284,358,75])
        self.assertEqual(sum(f["rows"] for f in self.doc["files"].values()),1044)
        self.assertEqual(sum(f["bytes"] for f in self.doc["files"].values()),1186881)

    def test_conditional_selection(self):
        corpus = {v["start"]:v for v in self.doc["census"]}
        self.assertEqual(corpus[DAILY]["matches"],[DAILY,0x50E50B0])
        self.assertEqual(sites.choice(corpus[DAILY]["matches"],[(162,BLOCK)]),DAILY)
        with self.assertRaises(ValueError):
            sites.choice(corpus[DAILY]["matches"],[])
        with self.assertRaises(ValueError):
            sites.choice(corpus[DAILY]["matches"],[(162,LOOKUP)])
        self.assertEqual(len(corpus[KEY]["matches"]),5)
        self.assertEqual(sites.edge(INDEX,INDEX+84),sites.edge(PAIR,PAIR+81))
        self.assertEqual(sites.edge(PAIR,PAIR+225),LOOKUP)
        self.assertEqual(sites.edge(RECORD,RECORD+206),BLOCK)
        self.assertEqual(sites.edge(BLOCK,BLOCK+270),CLOSE)
        for a,child in ROLLING.items():
            matches = corpus[a]["matches"]
            self.assertEqual(len(matches),37)
            self.assertEqual(sites.choice(matches,[(317,child)]),a)
        with self.assertRaises(ValueError):
            sites.operands(sites.FORWARD,{0x118:"add r15, 0x148"})

    def test_preserved_and_new_operands(self):
        old, source = audit.earlier()
        checked = 0
        for a,w in self.old.items():
            pos = old[a]["source_offset"]
            old_bytes = bytearray(source[pos:pos+w["end"]-a])
            self.assertEqual(r.sha(old_bytes),w["source_body_sha256"])
            for field in w["relocations"]:
                off = field["offset"]
                self.assertEqual(old_bytes[off:off+4],bytes(4))
                struct.pack_into("<i",old_bytes,off,field["destination"]-a-off-4)
                checked += 1
            self.assertEqual(old_bytes,r.body(a))
            for field in w["relocations"]:
                bad = bytearray(old_bytes)
                off = field["offset"]
                struct.pack_into("<i",bad,off,field["destination"]+8-a-off-4)
                self.assertTrue(byte_progress.compare(bad,r.body(a),w["relocations"])["relocation_qualified"])
                self.assertNotEqual(bad,r.body(a))
            fields = self.rows[a]["relocations"]
            for i,f in enumerate(fields):
                if f not in w["relocations"]:
                    wrong = fields.copy()
                    wrong[i] = dict(f,destination=f["destination"]+8)
                    with self.assertRaisesRegex(ValueError,"known address"):
                        audit.preserve(a,self.raw(a),wrong)
        self.assertEqual(checked,10)

    def test_all_relocations_and_frames(self):
        total = 0
        for a,row in self.rows.items():
            raw, fields = self.raw(a),row["relocations"]
            with self.assertRaises(ValueError):
                audit.check_section(a,raw,dict(row,relocations=fields[:-1]))
            for i,f in enumerate(fields):
                total += 1
                moved = bytearray(raw)
                moved[f["offset"]] ^= 1
                with self.assertRaises(ValueError):
                    audit.check_section(a,moved,row)
                for key in ("offset","width","addend","destination","role","kind"):
                    trial = fields.copy()
                    trial[i] = dict(f,**{key:f[key]+"!" if key=="role" else f[key]+1})
                    with self.assertRaises(ValueError):
                        audit.check_section(a,raw,dict(row,relocations=trial))
            for k in ("cie","cfa","personality","table"):
                with self.assertRaisesRegex(ValueError,"unwind"):
                    audit.check_section(a,raw,dict(row,**{k:"changed"}))
            for i,site in enumerate(row["sites"]):
                for j in range(len(site)):
                    candidate = copy.deepcopy(row)
                    candidate["sites"][i][j] ^= 1
                    with self.assertRaisesRegex(ValueError,"unwind"):
                        audit.check_section(a,raw,candidate)
        self.assertEqual(total,166)

    def test_earlier_excerpts(self):
        rows, data = audit.earlier()
        for a in WINDOWS:
            previous = rows[a]
            start = previous["source_offset"]
            raw = data[start:start+previous["end"]-a]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), self.old[a]["source_body_sha256"])
            self.assertEqual(previous["target_body_sha256"], self.old[a]["target_body_sha256"])
            expected = [(f["offset"],f["kind"],f["addend"]) for f in previous["relocations"]]
            actual = [(f["offset"],f["kind"],f["addend"]) for f in self.old[a]["relocations"]]
            self.assertEqual(actual,expected)


if __name__ == "__main__":
    unittest.main()
