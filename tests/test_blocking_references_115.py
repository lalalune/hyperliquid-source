"""Independent checks of the #115 runtime references in conditional blocking."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from bole_rate115 import load_image
from byte_progress import compare, load_registry
from replaced_rows import placed_rows

HERE = Path("research/work-items/RE-001-node115-blocking-references")
ORIGINAL = ROOT / HERE.parent / "RE-001-node115-foundation-blocking"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(raw):
    return sha256(raw).hexdigest()


class BlockingReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = load_image()
        cls.base, cls.text = cls.im.text_bytes()
        cls.doc = json.loads((ROOT / HERE / "comparison.json").read_bytes())
        cls.parents = {r["start"] for r in cls.doc["records"]}

    def checked_body(self, row):
        a, end = row["start"], row["end"]
        self.assertEqual(self.im.exact_fde(a), (a, end))
        b = self.text[a-self.base:end-self.base]
        self.assertEqual(digest(b), row.get("sha256", row.get("target_body_sha256")))
        return b

    def test_disjoint_captures_and_outer_calls(self):
        self.assertEqual(digest(self.im.blob), TARGET)
        self.assertEqual(self.doc["target_sha256"], TARGET)
        self.assertEqual(len(self.parents), 20)
        census = {r["start"]: r for r in self.doc["survey"]}
        self.assertTrue(self.parents.isdisjoint(census))
        self.assertEqual(len(census), 31)
        counts = Counter()
        for a, row in census.items():
            self.checked_body(row)
            site = row["site"]
            self.assertEqual(self.im.location(site, self.im.relative()), ("base/src/u.rs", 531, 9))
            counts[site, tuple(map(len, row["shared"]))] += 1
        self.assertEqual(counts, {(0x64375a8, (20, 15)): 11, (0x649db00, (15, 20)): 19,
                                  (0x648f2e8, (15, 15)): 1})
        self.assertEqual(census[0x452aab0]["site"], 0x648f2e8)
        anchors = self.doc["witnesses"]
        self.assertEqual([w["start"] for w in anchors], [0x269ae20, 0x269ab70, 0x4e35990, 0x4e35e90])
        for w in anchors:
            a = w["start"]
            raw = self.checked_body(w)
            self.assertEqual(w["sha256"], census[a]["sha256"])
            self.assertIn(len(raw), (629, 686))
            group = self.doc["groups"][int(a >= 0x4000000)]
            self.assertEqual(len(group), 20)
            self.assertEqual(group["tls"], [22, -0x1130])
            self.assertEqual(group["site"], [2, census[a]["site"]])
            for role, (kind, d) in group.items():
                pc = next(pc for pc, k, dest in w["refs"] if (k, dest) == (kind, d))
                n = {2: 7, 4: 5, 9: 6, 22: 7}[kind]
                op = raw[pc-a:pc-a+n]
                if kind == 22:
                    self.assertEqual(op[1], 0xc7)
                else:
                    self.assertTrue(op.startswith({2: b"\x48\x8d", 4: b"\xe8", 9: b"\xff\x15"}[kind]), role)
                self.assertEqual(struct.unpack_from("<i", op, n-4)[0], d if kind == 22 else d-pc-n)

    def test_undo_references_and_reject_region_swap(self):
        old = json.loads((ORIGINAL / "records.json").read_bytes())
        original = {r["start"]: r for r in old["records"] if not r["dependency"]}
        self.assertEqual(set(original), self.parents)
        code = bytes.fromhex((ORIGINAL / "rebuilt.hex").read_text())
        blob = (ROOT / HERE / "placed.bin").read_bytes()
        previous = json.loads((ROOT / HERE / "previous.json").read_bytes())
        db = load_registry(ROOT)
        rows = [w for w in db["windows"] if w["target"] == "node115" and w["start"] in self.parents]
        windows = {w["start"]: w for w in placed_rows(ROOT, rows, "RE-002-node115-foundation-scheduler-setup")}
        archive_path = HERE.parent / "RE-002-node115-foundation-scheduler-setup/previous.json"
        earlier = json.loads((ROOT / archive_path).read_bytes())
        kinds = Counter()
        before = after = offset = 0
        for i, (r, prior) in enumerate(zip(self.doc["records"], previous, strict=True)):
            a = r["start"]
            w, old = windows[a], original[a]
            prior_ref = w["prior_candidate"]
            self.assertEqual(prior_ref["path"], str(archive_path))
            w = earlier[prior_ref["pointer"][0]]
            self.assertEqual((w["id"], w["start"]), (r["id"], a))
            target = self.checked_body(r)
            group = self.doc["groups"][r["region"]]
            other = self.doc["groups"][1-r["region"]]
            self.assertEqual(r["region"], int(a >= 0x4000000))
            self.assertEqual((prior["id"], w["id"], r["prior_index"]), (r["id"], r["id"], i))
            self.assertEqual(w["prior_candidate"], dict(path=str(HERE / "previous.json"), pointer=[i]))
            self.assertEqual(w["placement"], dict(path=str(HERE / "comparison.json"), pointer=["records", i]))
            self.assertEqual(w["relocations"], dict(path=str(HERE / "comparison.json"),
                                                    pointer=["records", i, "relocations"]))
            self.assertEqual((w["source"]["offset"], r["source_offset"]), (offset, offset))
            self.assertEqual(w["source"]["path"], str(HERE / "placed.bin"))
            source = code[old["source_offset"]:old["source_offset"]+len(target)]
            linked = blob[offset:offset+len(target)]
            self.assertEqual(digest(linked), r["source_body_sha256"])
            self.assertEqual(digest(linked), w["source"]["body_sha256"])
            self.assertEqual(digest(source), r["unlinked_sha256"])
            self.assertEqual(digest(source), prior["source"]["body_sha256"])
            undone, swapped = bytearray(linked), bytearray(linked)
            pending = []
            changes = 0
            for m, edge, f in zip(old["relocations"], old["bindings"], r["plan"], strict=True):
                pos, role, k = f["offset"], f["role"], f["kind"]
                self.assertEqual((pos, k), (m["offset"], m["kind"]))
                self.assertEqual(edge["destination"], f["observed"])
                if role in ("scheduler", "work"):
                    self.assertNotIn("predicted", f)
                    self.assertEqual(linked[pos:pos+4], bytes(4))
                    pending.append(m)
                    continue
                kinds[k] += 1
                d = f["predicted"]
                self.assertEqual([k, d], group[role])
                self.assertEqual(d, edge["destination"])
                self.assertEqual(struct.unpack_from("<i", linked, pos)[0], d if k == 22 else d-a-pos-4)
                if k == 22:
                    prefixes = {"49c7c4": "4c8b25", "48c7c1": "488b0d"}
                    undone[pos-3:pos] = bytes.fromhex(prefixes[linked[pos-3:pos].hex()])
                undone[pos:pos+4] = bytes(4)
                if other[role][1] != d:
                    changes += 1
                    struct.pack_into("<i", swapped, pos, other[role][1]-a-pos-4)
                shifted = bytearray(linked)
                struct.pack_into("<i", shifted, pos, (d if k == 22 else d-a-pos-4)+8)
                control = compare(shifted, target, r["relocations"])
                self.assertFalse(control["relocation_qualified"])
                self.assertEqual(control["non_relocation_difference_offsets"], f["shifted_differences"])
            self.assertEqual((changes, len(pending)), (6, 3))
            self.assertEqual(pending, r["relocations"])
            self.assertEqual(undone, source)
            self.assertEqual(swapped.hex(), r["swapped_hex"])
            self.assertEqual(compare(swapped, target, pending), r["swapped"])
            self.assertFalse(r["swapped"]["relocation_qualified"])
            self.assertEqual(compare(linked, target, pending), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertFalse(r["comparison"]["raw_equal"])
            before += old["comparison"]["raw_equal_bytes"]
            after += r["comparison"]["raw_equal_bytes"]
            offset += len(linked)
        self.assertEqual(kinds, {2: 240, 4: 60, 9: 180, 22: 23})
        self.assertEqual((offset, len(blob), before, after), (10738, 10738, 8545, 10535))
