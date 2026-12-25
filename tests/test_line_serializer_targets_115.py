"""Independent replay, corruption tests and registry checks for the bare JSON writer calls."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-line-serializer-targets"
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / "tools"))
import audit
import byte_progress
import placements
import roles
import verify_lines


class LineSerializerTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = audit.replay()
        cls.buffer = (PACKET / "bodies.bin").read_bytes()
        cls.rows = {f["start"]: f for f in cls.doc["records"]}

    def section(self, a):
        row = self.rows[a]
        pos = row["source_offset"]
        return self.buffer[pos:pos+row["end"]-a]

    def test_census_and_totals(self):
        self.assertEqual(len(self.buffer), 5627)
        self.assertEqual([(v["length"], v["functions"], len(v["matches"]))
                          for v in self.doc["populations"]],
                         [(281, 94, 2), (326, 124, 1), (736, 30, 1), (824, 58, 1),
                          (472, 82, 1), (2600, 3, 1), (388, 93, 30)])
        stats = [self.rows[a]["comparison"] for a in roles.NEW]
        self.assertEqual([sum(x[k] for x in stats) for k in (
            "bytes", "raw_equal_bytes", "equal_non_relocation_bytes", "relocation_bytes",
            "relocation_qualified", "raw_equal")], [5520, 4980, 4896, 624, 7, 0])
        self.assertEqual(self.doc["former"]["comparison"]["non_relocation_difference_offsets"],
                         [58, 72, 106])
        self.assertEqual(self.doc["stock"], dict(quorum=281, fields=[396, 430], response=769))
        self.assertEqual([(v["rows"], v["length"]) for v in self.doc["jsonl"].values()],
                         [(266, 23344), (60, 847944)])
        graph = self.doc["graph"]
        self.assertEqual((len(graph), sum(g["length"] for g in graph),
                          sum(g["operands"] for g in graph)), (71, 30977, 727))
        self.assertEqual(len(self.doc["outside"]), 7)

    def test_equal_sections_have_distinct_destinations(self):
        lo, hi, replica = self.doc["writers"]
        self.assertEqual(lo["basis"]["sibling"], 0x25F19B0)
        self.assertEqual(hi["basis"]["sibling"], 0x50E5FC0)
        self.assertEqual(replica["basis"]["call"], 0x5A8B29A)
        self.assertEqual(self.section(roles.EARLY), self.section(roles.LATE))
        self.assertEqual(len(set(self.section(a) for a in roles.ROOTS)), 1)
        self.assertEqual(len(self.doc["callers"]), 7)
        self.assertEqual(sum(len(x["comparison"]["raw_difference_offsets"])
                             for x in self.doc["writers"]), 10)
        for a, dest in roles.ROOTS.items():
            self.assertEqual(placements.call(a, 79), dest)
            row = self.rows[a]
            body = placements.partial(self.section(a), a, row["relocations"])
            for other in set(roles.ROOTS.values())-{dest}:
                # Same flags and instruction sizes. A mask alone accepts either wrong call.
                wrong = bytearray(body)
                struct.pack_into("<i", wrong, 79, other-a-83)
                target = roles.r.body(a)
                self.assertNotEqual(wrong, target)
                self.assertTrue(roles.p.compare(wrong, target, row["relocations"])["relocation_qualified"])
                with self.assertRaises(ValueError):
                    audit.earlier(a, self.section(a), row, {"destination": other})
        with self.assertRaises(ValueError):
            placements.unique([roles.EARLY, roles.LATE])
        with self.assertRaises(ValueError):
            placements.unique([])

    def test_every_relocation_has_a_fixed_role(self):
        tested = 0
        for a, row in self.rows.items():
            raw = self.section(a)
            fields = row["relocations"]
            with self.assertRaises(ValueError):
                roles.q.place(raw, a, fields[:-1])
            for i, f in enumerate(fields):
                mutated = bytearray(raw)
                mutated[f["offset"]] ^= 1
                with self.assertRaises(ValueError):
                    roles.q.place(mutated, a, fields)
                for key in ("offset", "width", "kind", "addend", "destination", "role"):
                    bad = fields.copy()
                    replacement = f[key]+"!" if key == "role" else f[key]+1
                    bad[i] = dict(f, **{key:replacement})
                    with self.assertRaises(ValueError):
                        roles.q.place(raw, a, bad)
                tested += 1
        self.assertEqual(tested, 189)

    def test_no_room_to_change_fixed_bytes_or_frames(self):
        for a, row in self.rows.items():
            raw = self.section(a)
            mask = {j for f in row["relocations"] for j in range(f["offset"], f["offset"]+4)}
            bad = bytes(c if i in mask else c ^ 1 for i, c in enumerate(raw))
            self.assertFalse(roles.p.compare(bad, roles.r.body(a), row["relocations"])["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "placed bytes"):
                audit.unplaced(bad, a, dict(row, source_body_sha256=sha256(bad).hexdigest()))
            for key in ("cie", "cfa", "personality", "table"):
                changed = dict(row, **{key:"invalid"})
                with self.assertRaisesRegex(ValueError, "unwind"):
                    audit.unplaced(raw, a, changed)
            for index, site in enumerate(row["sites"]):
                for field in range(len(site)):
                    changed = deepcopy(row)
                    changed["sites"][index][field] += 1
                    with self.assertRaisesRegex(ValueError, "unwind"):
                        audit.unplaced(raw, a, changed)

    def test_switch_and_external_tag_records(self):
        table = roles.r.read(roles.TABLE, 60)
        for i in range(15):
            mutated = bytearray(table)
            mutated[4*i] ^= 1
            with self.assertRaises(ValueError):
                verify_lines.table_offsets(mutated, roles.TABLE, roles.SUCCESS)
        self.assertEqual(len(self.doc["tags"]), 17)
        for target, (name, _, value, _, index) in roles.DESCRIPTORS.items():
            raw = roles.r.read(target, 40)
            verify_lines.labels(raw, [name, value], target)
            for i in range(40):
                bad = bytearray(raw)
                bad[i] ^= 1
                with self.assertRaises(ValueError):
                    verify_lines.labels(bad, [name, value], target)
            with self.assertRaises(ValueError):
                verify_lines.labels(raw, [name, value+b"x"], target)

    def test_one_registration_per_target(self):
        registry = byte_progress.load_registry(ROOT)
        self.assertNotIn(self.doc["former"]["id"], [w["id"] for w in registry["windows"]])
        evidence = str((PACKET / "records.json").relative_to(ROOT))
        code = str((PACKET / "bodies.bin").relative_to(ROOT))
        for key in (evidence, code):
            self.assertEqual(registry["evidence_sha256"][key], sha256((ROOT / key).read_bytes()).hexdigest())
        active = [w for w in registry["windows"] if w["target"] == "node115" and w["start"] in self.rows]
        self.assertEqual(len(active), 10)
        self.assertEqual(set(self.rows), {w["start"] for w in active})
        for live_w in active:
            a = live_w["start"]
            w = live_w
            while w["evidence"] != evidence and "prior_candidate" in w:
                w = w["prior_candidate"]
            self.assertEqual((live_w["start"], live_w["end"], live_w["target_body_sha256"]),
                             (w["start"], w["end"], w["target_body_sha256"]))
            group, index, fields = w["relocations"]["pointer"]
            self.assertEqual(w["evidence"], evidence)
            self.assertEqual(w["relocations"]["path"], evidence)
            self.assertEqual(fields, "relocations")
            row = self.doc[group][index]
            self.assertEqual((a, w["end"], w["target_body_sha256"]),
                             (row["start"], row["end"], row["target_body_sha256"]))
            self.assertEqual(w["source"]["body_sha256"], row["source_body_sha256"])
            self.assertEqual(w.get("dependency"), "vendored-crates" if a == roles.LIST else None)
            if a in roles.ROOTS:
                self.assertEqual(w["source"]["path"], str((placements.OLD / "linked-code.bin").relative_to(ROOT)))
                self.assertEqual((group, len(row["relocations"])), ("writers", 1))
                self.assertEqual(w["id"], f"node115-fp-json-line-writer-{a:x}")
            else:
                self.assertEqual((group, w["source"]["path"]), ("records", code))
                self.assertEqual(w["source"]["offset"], row["source_offset"])


if __name__ == "__main__":
    unittest.main()
