"""Independently undo #115 L1Map placements and check their witnesses."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

from replaced_rows import placed_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from fde_extents import fde_extents
from foundation_init_array_census import load_sections, relative_relocations, section_table

HERE = Path("research/work-items/RE-001-node115-l1map-dispatch-references")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(raw):
    return sha256(raw).hexdigest()


def dest(raw, addr, offset):
    return addr + offset + 4 + int.from_bytes(raw[offset:offset+4], "little", signed=True)


class EntryReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.sections = section_table(load_sections(cls.node))
        cls.frames = {f["start"]: f["end"] for f in fde_extents(cls.node)[1] if f["section"] == ".text"}
        cls.doc = json.loads((ROOT / HERE / "comparison.json").read_bytes())
        cls.groups = {w["start"]: w for w in cls.doc["witnesses"]}

    def read(self, a, n):
        s, = [s for s in self.sections.values() if s["flags"] & 2 and
              s["addr"] <= a and a + n <= s["addr"] + s["size"]]
        offset = s["offset"] + a - s["addr"]
        return self.node[offset:offset+n]

    def test_separate_entry_paths(self):
        self.assertEqual(digest(self.node), TARGET)
        self.assertEqual(self.doc["target_sha256"], TARGET)
        links, _ = relative_relocations(self.node, self.sections[".rela.dyn"])
        self.assertEqual(links[0x64df770], [0x1680bd0])
        for a, tree, queue, panic in [(0x2424a20, 0x2424aee, 0x2424b99, 0x2424be2),
                                      (0x3f14dc0, 0x3f14e52, 0x3f14ec2, 0x3f14f01),
                                      (0x4da3d30, 0x4da3e37, 0x4da3e60, 0x4da3eaa)]:
            body = self.read(a, self.frames[a] - a)
            w = self.groups[a]
            self.assertEqual(digest(body), w["sha256"])
            for pc, role in [(tree, "12insert_entry"), (queue, "10insert_mut")]:
                self.assertEqual(body[pc-a], 0xe8)
                self.assertEqual(dest(body, a, pc-a+1), w[role])
                self.assertIn(w[role], self.frames)
            for pc, role in [(panic+3, "message"), (panic+10, "Location"), (panic+21, "expect")]:
                self.assertEqual(dest(body, a, pc-a), w[role])
            self.assertEqual(w["expect"], 0x64df770)
            self.assertEqual(self.read(w["message"], 20), b"Out of bounds access")
            path, = links[w["Location"]]
            self.assertEqual(self.read(path, 24), b"base/src/l1_map/entry.rs")
            self.assertEqual(struct.unpack("<QII", self.read(w["Location"]+8, 16)), (24, 64, 17))

    def test_all_layouts_and_unresolved_references(self):
        old = ROOT / HERE.parent / "RE-001-node115-l1map-pairs/linked-comparison.json"
        pairs = json.loads(old.read_bytes())
        saved = {r["id"]: r for r in pairs["entries"] + pairs["rejected"]}
        excluded = {int(key.split("-")[-1], 16) for key in saved}
        self.assertTrue(excluded.isdisjoint(self.groups))
        expected = set(saved) - {r["id"] for r in pairs["entries"] if r["trials"] == 1}
        self.assertEqual(len(expected), 101)
        previous = json.loads((ROOT / HERE / "previous.json").read_bytes())
        blob = (ROOT / HERE / "placed.bin").read_bytes()
        registry = load_registry(ROOT)
        windows = {w["id"]: w for w in registry["windows"] if w["id"] in expected}
        windows = {w["id"]: w for w in placed_rows(ROOT, windows.values(), HERE.name)}
        successes, misses, first = Counter(), [], Counter()
        offset = before = after = pending = 0
        for i, (r, prior) in enumerate(zip(self.doc["records"], previous, strict=True)):
            expected.remove(r["id"])
            w = windows[r["id"]]
            a, end = r["start"], r["end"]
            self.assertEqual((w["start"], w["end"], self.frames[a]), (a, end, end))
            self.assertEqual((prior["id"], r["prior_index"]), (w["id"], i))
            self.assertEqual(w["prior_candidate"], dict(path=str(HERE / "previous.json"), pointer=[i]))
            self.assertEqual(w["relocations"], dict(path=str(HERE / "comparison.json"),
                                                    pointer=["records", i, "relocations"]))
            self.assertEqual(w["source"]["path"], str(HERE / "placed.bin"))
            self.assertEqual((r["source_offset"], w["source"]["offset"]), (offset, offset))
            original = prior["source"]
            o = original["offset"]
            raw = (ROOT / original["path"]).read_bytes()[o:o+end-a]
            placed = blob[offset:offset+end-a]
            native = self.read(a, end-a)
            trial = bytes.fromhex(r["rejected_hex"]) if "rejected_hex" in r else placed
            for body, key, known in [(native, "target_body_sha256", w["target_body_sha256"]),
                                     (placed, "source_body_sha256", w["source"]["body_sha256"]),
                                     (raw, "unlinked_sha256", original["body_sha256"])]:
                self.assertEqual((digest(body), r[key]), (known, known))
            self.assertEqual(digest(trial), r["trial_sha256"])
            aliases = sorted(at["choices"] for at in saved[r["id"]]["attempts"])
            self.assertEqual(aliases, r["aliases"])
            witness = min(self.groups, key=lambda v: abs(v-a))
            self.assertEqual(witness, r["witness"])
            self.assertLess(abs(witness-a), 65536)
            undone = bytearray(placed)
            remaining, unpredicted = [], []
            first[r["plan"][0]["role"]] += 1
            for j, f in enumerate(r["plan"]):
                pos, role = f["offset"], f["role"]
                shape = dict(offset=pos, kind=[4, 4, 2, 2, 9][j], width=4, addend=-4)
                self.assertEqual({k: f[k] for k in shape}, shape)
                if j < 2:
                    choices = sorted({v for pair in aliases for v in pair[j]})
                    self.assertEqual(f["choices"], choices)
                    self.assertTrue(excluded.isdisjoint(choices))
                    for v in choices:
                        self.assertIn(v, self.frames)
                        self.assertLessEqual(abs(self.groups[witness][role]-v), 65536)
                    d = choices[0] if len(choices) == 1 else None
                else:
                    d = self.groups[witness][role]
                self.assertEqual(f.get("destination"), d)
                self.assertEqual(raw[pos:pos+4], bytes(4))
                self.assertEqual(f["observed"], dest(native, a, pos))
                if d is None:
                    self.assertEqual(trial[pos:pos+4], bytes(4))
                    unpredicted.append(shape)
                else:
                    self.assertEqual(dest(trial, a, pos), d)
                if d != f["observed"]:
                    remaining.append(shape)
                    if d is not None:
                        misses.append((a, d, f["observed"]))
                    continue
                self.assertEqual(dest(placed, a, pos), d)
                undone[pos:pos+4] = bytes(4)
                shifted = bytearray(placed)
                struct.pack_into("<i", shifted, pos, d+8-a-pos-4)
                bad = compare(shifted, native, r["relocations"])
                self.assertFalse(bad["relocation_qualified"])
                self.assertEqual(bad["non_relocation_difference_offsets"], f["shifted_differences"])
                successes[role] += 1
            self.assertEqual(undone, raw)
            self.assertEqual(remaining, r["relocations"])
            self.assertEqual(compare(trial, native, unpredicted), r["trial"])
            self.assertEqual(r["trial"]["relocation_qualified"], "rejected_hex" not in r)
            self.assertEqual(compare(placed, native, remaining), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertFalse(r["comparison"]["raw_equal"])
            corrupt = bytearray(placed)
            corrupt[0] ^= 1
            self.assertFalse(compare(corrupt, native, remaining)["relocation_qualified"])
            offset += end-a
            pending += len(remaining)
            before += sum(x == y for x, y in zip(raw, native, strict=True))
            after += r["comparison"]["raw_equal_bytes"]
        self.assertFalse(expected)
        self.assertEqual(first, {"12insert_entry": 97, "10insert_mut": 4})
        self.assertEqual(successes, {"12insert_entry": 8, "10insert_mut": 1, "expect": 101,
                                     "Location": 101, "message": 101})
        self.assertEqual(successes, self.doc["roles"])
        self.assertEqual((len(misses), len({a for a, _, _ in misses})), (11, 10))
        self.assertIn((0x3f154c0, 0x370a290, 0x3707410), misses)
        self.assertIn((0x3f154c0, 0x454da20, 0x4547d00), misses)
        self.assertEqual((offset, len(blob), before, after, pending), (32353, 32353, 30520, 31733, 193))
