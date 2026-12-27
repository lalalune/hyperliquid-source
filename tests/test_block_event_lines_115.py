"""Byte, field, dispatch and producer controls for the eight block-event families."""
from hashlib import sha256
from pathlib import Path
import struct
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-block-event-lines"
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / "tools"))
import audit
import byte_progress
import identify
import verify_events
from families import FAMILIES, NEW, PAIRED, PUTS, ROLLS, WRITERS
from roles import FIELDS, TABLES, q, r


class BlockEventLines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = audit.replay()
        code = (PACKET / "bodies.bin").read_bytes()
        cls.archive = {v[0]:audit.section(code, v) for v in cls.doc["layout"]}
        cls.earlier = {v["start"]:v for v in cls.doc["writers"]}

    def test_full_scope(self):
        self.assertEqual(len(self.archive), 93)
        self.assertEqual(set(self.earlier), set(WRITERS))
        self.assertEqual(len({a[1] for a in self.doc["layout"]}), 35)
        self.assertEqual((len(FIELDS), sum(len(r.body(a)) for a in FIELDS),
                          sum(map(len, FIELDS.values()))), (167, 72628, 1827))
        for group, counts in (("records", (7, 5739, 5303, 5235, 126)),
                              ("writers", (48, 21120, 20972, 20924, 49))):
            rows = self.doc[group]
            stats = [w["comparison"] for w in rows]
            self.assertTrue(all(x["relocation_qualified"] and not x["raw_equal"] for x in stats))
            self.assertEqual((len(rows), sum(x["bytes"] for x in stats),
                              sum(x["raw_equal_bytes"] for x in stats),
                              sum(x["equal_non_relocation_bytes"] for x in stats),
                              sum(len(w["relocations"]) for w in rows)), counts)
        for selected,total in ((ROLLS,72), (PUTS,98)):
            self.assertEqual(sum(len(self.archive[a][1]["sites"]) for a in selected), total)
        self.assertEqual(self.doc["controls"]["vector_length"], 1183)
        self.assertEqual(len(self.doc["controls"]["differences"]), 40)
        files = self.doc["outputs"]
        self.assertEqual(set(files), {f.stream+".jsonl" for f in FAMILIES})
        self.assertTrue(all(v["rows"] == 128 for v in files.values()))
        self.assertEqual(sum(v["bytes"] for v in files.values()), 2028047)

    def test_ambiguous_headers_and_entries(self):
        counts = {x["start"]:x["matches"] for x in self.doc["populations"]}
        self.assertEqual(len(set(f.width for f in FAMILIES)), 8)
        for slot,f in enumerate(FAMILIES):
            self.assertEqual(identify.producer(slot, f), self.doc["routes"][slot])
            event, one, batch = f.records
            self.assertEqual((counts[event], counts[one], counts[batch]), (1,1,8))
            self.assertEqual(counts[f.entries[0]], 1 if f.puts[0] == PAIRED else 7)
            self.assertEqual(counts[f.rolling[0]], 37)
            with self.assertRaises(ValueError):
                identify.producer(slot, f._replace(width=f.width+8))
            with self.assertRaises(ValueError):
                identify.producer((slot+1)%8, f)
            with self.assertRaises(ValueError):
                identify.producer(slot, f._replace(rolling=(f.rolling[1],f.rolling[0],f.rolling[2])))
        with self.assertRaises(ValueError):
            identify.unique([])
        with self.assertRaises(ValueError):
            identify.unique([1,2])

    def test_unmasked_bytes_and_all_compiler_fields(self):
        tested = 0
        for a,(raw,row) in self.archive.items():
            fields = row["relocations"]
            with self.assertRaises(ValueError):
                audit.verify_raw(a, raw, fields[:-1])
            masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
            bad = bytes(v if i in masked else v^1 for i,v in enumerate(raw))
            with self.assertRaisesRegex(ValueError, "placement"):
                audit.verify_raw(a, bad, fields)
            for index,f in enumerate(fields):
                altered = bytearray(raw)
                altered[f["offset"]] ^= 1
                with self.assertRaises(ValueError):
                    audit.verify_raw(a, altered, fields)
                for key in ("offset", "width", "kind", "addend", "role", "destination"):
                    changed = fields.copy()
                    value = f[key]+"!" if key == "role" else f[key]+1
                    changed[index] = dict(f, **{key:value})
                    with self.assertRaises(ValueError):
                        audit.verify_raw(a, raw, changed)
                tested += 1
        self.assertEqual(tested, sum(len(FIELDS[a]) for a in self.archive))

    def test_each_earlier_operand_is_preserved(self):
        previous, source = audit.prior()
        for a,w in self.earlier.items():
            raw,row = self.archive[a]
            fields = row["relocations"]
            self.assertEqual(audit.legacy(a, raw, fields), w)
            pos = previous[a]["source_offset"]
            part = source[pos:pos+len(raw)]
            self.assertEqual(sha256(part).hexdigest(), w["source_body_sha256"])
            self.assertEqual({f["offset"] for f in w["relocations"]},
                             ({116,244} if a == PAIRED else {317} if a in ROLLS else {79}))
            original = bytearray(part)
            for f in w["relocations"]:
                off = f["offset"]
                self.assertEqual(part[off:off+4], bytes(4))
                struct.pack_into("<i", original, off, f["destination"]-a-off-4)
            self.assertEqual(original, r.body(a))
            for f in w["relocations"]:
                # A target shifted eight bytes stays inside the mask but fails the placement.
                wrong = bytearray(original)
                off = f["offset"]
                struct.pack_into("<i", wrong, off, f["destination"]+8-a-off-4)
                self.assertTrue(byte_progress.compare(wrong, r.body(a), w["relocations"])["relocation_qualified"])
                self.assertNotEqual(wrong, r.body(a))
            earlier = {v["offset"] for v in previous[a]["placements"]}
            for i,f in enumerate(fields):
                if f["offset"] in earlier:
                    altered = fields.copy()
                    altered[i] = dict(f, destination=f["destination"]+8)
                    with self.assertRaisesRegex(ValueError, "previous placement"):
                        audit.legacy(a,raw,altered)

    def test_switch_edges(self):
        self.assertEqual(sorted(len(x[1]) for x in TABLES.values()), [5,6,40])
        for pc,(fn, choices) in TABLES.items():
            raw = r.read(pc,4*len(choices))
            for i,(offset, address, key) in enumerate(choices):
                self.assertEqual(r.read(address,len(key)),key)
                self.assertIn(offset, {op.address for op in identify.instructions(fn)})
                changed = bytearray(raw)
                changed[4*i] ^= 1
                with self.assertRaisesRegex(ValueError,"enum tags"):
                    verify_events.targets(changed,pc,fn,choices)

    def test_registry(self):
        tree = byte_progress.load_registry(ROOT)
        report = str((PACKET / "records.json").relative_to(ROOT))
        code = str((PACKET / "bodies.bin").relative_to(ROOT))
        for path in (report,code):
            self.assertEqual(tree["evidence_sha256"][path], sha256((ROOT / path).read_bytes()).hexdigest())
        wanted = set(NEW)|set(WRITERS)
        rows = [x for x in tree["windows"] if x["target"] == "node115" and x["start"] in wanted]
        self.assertEqual(len(rows),55)
        self.assertEqual({x["start"] for x in rows},wanted)
        for w in packet_rows(ROOT, rows, PACKET.name):
            a = w["start"]
            group,i,leaf = w["relocations"]["pointer"]
            row = self.doc[group][i]
            self.assertEqual((w["evidence"], w["relocations"]["path"], leaf), (report,report,"relocations"))
            self.assertEqual((a,w["end"],w["target_body_sha256"]),
                             (row["start"],row["end"],row["target_body_sha256"]))
            self.assertEqual(w["source"]["body_sha256"],row["source_body_sha256"])
            if a in WRITERS:
                self.assertEqual(group,"writers")
                self.assertEqual(w["source"]["path"],str((audit.OLDER/"linked-code.bin").relative_to(ROOT)))
            else:
                self.assertEqual((group,w["source"]["path"],w["source"]["offset"]),
                                 ("records",code,row["source_offset"]))
                self.assertEqual(w.get("dependency"),"vendored-crates" if a in NEW[:5] else None)


if __name__ == "__main__":
    unittest.main()
