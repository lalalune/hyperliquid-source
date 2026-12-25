"""Independently undo #115 L1Map placements and check their witnesses."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import fde_extents

HERE = Path("research/work-items/RE-001-node115-map-function-references")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(raw):
    return sha256(raw).hexdigest()


def dest(raw, addr, offset):
    return addr + offset + 4 + int.from_bytes(raw[offset:offset+4], "little", signed=True)


class MapReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text, = [s for s in sections(cls.node) if s["name"] == ".text"]
        cls.delta = text["offset"] - text["address"]
        cls.frames = {f["start"]: f["end"] for f in fde_extents(cls.node)[1] if f["section"] == ".text"}
        cls.report = json.loads((ROOT / HERE / "comparison.json").read_bytes())
        cls.measured = {r["start"] for r in cls.report["records"]}

    def body(self, start):
        return self.node[start + self.delta:self.frames[start] + self.delta]

    def test_distinct_region_witnesses(self):
        self.assertEqual(digest(self.node), TARGET)
        self.assertEqual(self.report["target_sha256"], TARGET)
        self.assertEqual(len(self.measured), 205)
        tags = Counter()
        seen = set()
        for packet, a, edges in self.report["anchors"]:
            self.assertNotIn(a, self.measured | seen)
            seen.add(a)
            code = self.body(a)
            self.assertEqual(set(edges), {"vector", "search" if packet == "demotion" else "sort"})
            for role, (pos, d) in edges.items():
                self.assertEqual(code[pos-1], 0xe8)
                self.assertEqual(dest(code, a, pos), d)
                self.assertIn(d, self.frames)
                self.assertNotIn(d, self.measured)
                regions = self.report["regions"]
                if packet == "demotion":
                    group = regions[str(a >> 20)]
                else:
                    group, = [g for g in regions.values() if g["tree"] == a >> 20]
                self.assertEqual(group[role], d >> 20)
            tags[packet] += 1
        self.assertEqual(tags, {"demotion": 22, "promotion": 82})

    def test_compiler_bytes_masks_and_failed_trials(self):
        p = ROOT / HERE
        db = load_registry(ROOT)
        live = {w["id"]: w for w in db["windows"]}
        data = (p / "placed.bin").read_bytes()
        before = json.loads((p / "previous.json").read_bytes())
        for file in ("comparison.json", "previous.json", "placed.bin"):
            self.assertEqual(digest((p / file).read_bytes()), db["evidence_sha256"][str(HERE / file)])
        original = {}
        for tag in ("lookup", "bulk"):
            parent = p.parent / ("RE-001-node115-foundation-map-" + tag)
            original[tag] = (bytes.fromhex((parent / "rebuilt.hex").read_text()),
                             json.loads((parent / "records.json").read_bytes())["records"])
        given = json.loads((p.parent / "RE-002-node115-thinlto-external-slots-link/bindings.json").read_bytes())
        external = {(k, s): d for k, s, d in given["bindings"]}
        off = registered = initial = final = pending = 0
        counts, rejected, exact = Counter(), {}, []
        for i, r in enumerate(self.report["records"]):
            a, w = r["start"], live[r["id"]]
            target = self.body(a)
            self.assertEqual((w["start"], w["end"]), (a, self.frames[a]))
            self.assertEqual(digest(target), r["target_body_sha256"])
            archive, rows = original[r["packet"]]
            old = rows[r["index"]]
            self.assertEqual(a, old["start"])
            self.assertIn(old["layout"], r["cases"])
            self.assertEqual(r["source_offset"], off)
            raw = archive[old["source_offset"]:old["source_offset"] + len(target)]
            placed = data[off:off+len(target)]
            self.assertEqual(digest(placed), r["source_body_sha256"])
            self.assertEqual(digest(raw), old["source_body_sha256"])
            trial = bytes.fromhex(r["rejected_hex"]) if "rejected_hex" in r else placed
            self.assertEqual(digest(trial), r["trial_sha256"])
            undone, shifted = bytearray(placed), bytearray(raw)
            remaining, unpredicted = [], []
            for spec, f in zip(old["relocations"], r["plan"], strict=True):
                pos, k = f["offset"], f["kind"]
                self.assertEqual(spec, dict(offset=pos, kind=k, addend=-4))
                self.assertEqual(raw[pos:pos+4], bytes(4))
                self.assertEqual(dest(target, a, pos), f["observed"])
                d = f.get("predicted")
                if d is None:
                    self.assertEqual(trial[pos:pos+4], bytes(4))
                    unpredicted.append(spec)
                else:
                    self.assertEqual(dest(trial, a, pos), d)
                    if f["role"] == "external":
                        self.assertEqual(external[k, f["symbol"]], d)
                    else:
                        self.assertEqual(f["candidates"], [d])
                        self.assertNotIn(d, self.measured)
                        self.assertEqual(d >> 20, self.report["regions"][str(a >> 20)][f["role"]])
                        helper = bytearray(self.body(d))
                        self.assertEqual(len(helper), f["helper_size"])
                        for j, _, _ in f["fields"]:
                            helper[j:j+4] = bytes(4)
                        self.assertEqual(digest(helper), f["helper_sha256"])
                if d != f["observed"]:
                    remaining.append(spec)
                    if d is not None:
                        rejected[a] = (pos, d, f["observed"])
                    continue
                self.assertEqual(dest(placed, a, pos), d)
                shifted[pos:pos+4] = (d + 8 - a - pos - 4).to_bytes(4, "little", signed=True)
                self.assertNotEqual(shifted[pos:pos+4], target[pos:pos+4])
                undone[pos:pos+4] = bytes(4)
                counts[f["role"]] += 1
            self.assertEqual(undone, raw)
            self.assertEqual(digest(shifted), r["shifted_sha256"])
            self.assertEqual(remaining, r["relocations"])
            self.assertEqual(compare(placed, target, remaining), r["comparison"])
            self.assertEqual(compare(trial, target, unpredicted), r["trial"])
            self.assertEqual(r["trial"]["relocation_qualified"], a not in rejected)
            self.assertEqual(placed == target, not remaining)
            if not remaining:
                exact.append(a)
            if "agy-foundation-relocation-fields" in str(w.get("evidence", "")) and isinstance(w.get("prior_candidate"), dict):
                w = w["prior_candidate"]
            if r["registered"]:
                self.assertEqual(r["previous"], registered)
                self.assertEqual(before[registered]["id"], r["id"])
                self.assertEqual(before[registered]["source"]["body_sha256"], digest(raw))
                self.assertEqual(w["source"]["path"], str(HERE / "placed.bin"))
                self.assertEqual(w["source"]["offset"], off)
                self.assertEqual(w["source"]["body_sha256"], digest(placed))
                self.assertEqual(w["placement"], dict(path=str(HERE / "comparison.json"), pointer=["records", i]))
                self.assertEqual(w["relocations"], dict(path=w["placement"]["path"],
                                 pointer=["records", i, "relocations"]) if remaining else None)
                registered += 1
            else:
                self.assertEqual(w["source"]["body_sha256"], digest(raw))
                self.assertEqual(raw, placed)
            pending += len(remaining)
            initial += sum(x == y for x, y in zip(raw, target, strict=True))
            final += sum(x == y for x, y in zip(placed, target, strict=True))
            off += len(target)
        self.assertEqual((off, len(data), initial, final), (135800, 135800, 129616, 132648))
        self.assertEqual((registered, pending, len(before)), (201, 899, 201))
        self.assertEqual(counts, {"external": 713, "search": 13, "vector": 10, "tree": 11, "sort": 22})
        self.assertEqual(exact, [0x3cc6540, 0x3ceacb0])
        self.assertEqual(rejected, {
            0x3cd6e10: (171, 0x3dba1f0, 0x3dbf930),
            0x2da2170: (181, 0x23a29f0, 0x23a23e0),
            0x4db06f0: (181, 0x5157d00, 0x5162960),
        })


if __name__ == "__main__":
    unittest.main()
