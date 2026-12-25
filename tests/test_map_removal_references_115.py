"""Replay the Foundation removal and entry placements from the original compiler streams."""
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
from fde_extents import fde_extents
from replaced_rows import placed_rows

HERE = Path("research/work-items/RE-001-node115-map-removal-references")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def dest(raw, a, p):
    return a+p+4+int.from_bytes(raw[p:p+4], "little", signed=True)


class MapRemovalReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image()
        cls.base, cls.text = cls.image.text_bytes()
        cls.frames = {f["start"]: f["end"] for f in fde_extents(cls.image.blob)[1] if f["section"] == ".text"}
        cls.report = json.loads((ROOT / HERE / "comparison.json").read_bytes())
        cls.measured = {r["start"] for r in cls.report["records"]}
        cls.edges = {int(a): links for a, links in cls.report["links"].items()}

    def body(self, a):
        return self.text[a-self.base:self.frames[a]-self.base]

    def test_error_witnesses(self):
        self.assertEqual(digest(self.image.blob), TARGET)
        self.assertEqual(self.report["target_sha256"], TARGET)
        self.assertEqual(len(self.measured), 38)
        anchors = self.report["anchors"]
        self.assertEqual(sorted(len(t["refs"]) for t in anchors), [6, 6, 79, 79, 79])
        relative = self.image.relative()

        def read(section, address, length):
            s = self.image.named[section]
            off = address - s["address"]
            self.assertTrue(0 <= off <= s["size"]-length)
            off += s["offset"]
            return self.image.blob[off:off+length]

        for t in anchors:
            for a, p, d in t["refs"]:
                self.assertNotIn(a, self.measured)
                raw = self.body(a)
                self.assertIn(raw[p-3:p], (b"\x48\x8d\x3d", b"\x48\x8d\x15"))
                self.assertEqual(dest(raw, a, p), d)
                if isinstance(t["value"], str):
                    literal = t["value"].encode()
                    self.assertEqual(read(".rodata", d, len(literal)), literal)
                else:
                    length, line, col = struct.unpack("<QII", read(".data.rel.ro", d+8, 16))
                    path = read(".rodata", relative[d], length).decode()
                    self.assertEqual([path, line, col], t["value"])
        for row in self.report["records"]:
            a = row["start"]
            for f in row["plan"]:
                if f["role"] != "data":
                    continue
                refs, = [t["refs"] for t in anchors if t["value"] == f["value"]]
                pair = sorted(refs, key=lambda x: (abs(a-x[0]), x))[:2]
                self.assertEqual(f["witnesses"], pair)
                self.assertNotEqual(pair[0][0], pair[1][0])
                self.assertEqual({entry[2] for entry in pair}, {f["predicted"]})

    def test_helpers_and_peer_joins(self):
        self.assertEqual(len(self.edges), 251)
        for a, fields in self.edges.items():
            raw = self.body(a)
            for items in fields.values():
                for p, d in items:
                    self.assertEqual(raw[p-1], 0xe8)
                    self.assertEqual(dest(raw, a, p), d)
                    self.assertNotIn(d, self.measured)
                    self.assertIn(d, self.frames)
        for row in self.report["records"]:
            a = row["start"]
            others = {b: edges for b, edges in self.edges.items() if b != a and b >> 20 == a >> 20}
            for f in row["plan"]:
                if "helpers" not in f:
                    continue
                tag = f["role"]
                self.assertIn([f["offset"], f["observed"]], self.edges[a][tag])
                region_tag = f.get("region_source", tag)
                regions = {d >> 20 for e in others.values() for _, d in e.get(region_tag, [])}
                if "near" in f:
                    self.assertFalse(regions)
                    near = sorted((b for b in self.edges if b != a and tag in self.edges[b]),
                                  key=lambda b: (abs(a-b), b))[:2]
                    self.assertEqual(near, f["near"])
                    regions = {d >> 20 for b in near for _, d in self.edges[b][tag]}
                self.assertEqual(sorted(regions), f["regions"])
                found = set()
                for h in f["helpers"]:
                    for b in h["sites"]:
                        self.assertNotIn(b, self.measured)
                        if regions:
                            self.assertIn(b >> 20, regions)
                        raw = bytearray(self.body(b))
                        self.assertEqual(len(raw), h["size"])
                        for p, _, _ in h["fields"]:
                            raw[p:p+4] = bytes(4)
                        self.assertEqual(digest(raw), h["sha256"])
                        found.add(b)
                self.assertEqual(sorted(found), f["candidates"])
                if len(found) == 1:
                    self.assertEqual((f["method"], f["predicted"]), ("shape", next(iter(found))))
                elif f.get("method") == "peer":
                    key, pos, value = f["join"]
                    self.assertNotEqual(key, tag)
                    self.assertNotEqual(pos, f["offset"])
                    self.assertEqual(dest(self.body(a), a, pos), value)
                    peers = sorted([b, p, d] for b, links in others.items()
                                   if any(x == value for _, x in links.get(key, []))
                                   if key != "search" or tag != "wrap_copy" or b in self.measured
                                   for p, d in links.get(tag, []))
                    self.assertEqual(peers, f["peers"])
                    self.assertEqual({x[2] for x in peers}, {f["predicted"]})
                    if tag in ("search", "wrap_copy", "vector"):
                        self.assertIn(f["predicted"], found)
                    if tag == "vector":
                        search, = [g for g in row["plan"] if g["role"] == "search"]
                        self.assertEqual((search["method"], search["predicted"]), ("shape", value))
                else:
                    self.assertNotIn("predicted", f)

    def test_compiler_bytes_masks_and_failed_trials(self):
        p = ROOT / HERE
        db = load_registry(ROOT)
        ids = {r["id"] for r in self.report["records"]}
        rows = [w for w in db["windows"] if w["id"] in ids]
        live = {w["id"]: w for w in placed_rows(ROOT, rows, HERE.name)}
        data = (p / "placed.bin").read_bytes()
        before = json.loads((p / "previous.json").read_bytes())
        for file in ("comparison.json", "previous.json", "placed.bin"):
            self.assertEqual(digest((p / file).read_bytes()), db["evidence_sha256"][str(HERE / file)])
        original = {}
        for tag in ("demotion", "wide", "removal"):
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
                if d != f["observed"]:
                    remaining.append(spec)
                    if d is not None:
                        rejected[a] = (pos, d, f["observed"])
                    continue
                self.assertEqual(dest(placed, a, pos), d)
                shifted[pos:pos+4] = (d + 8 - a - pos - 4).to_bytes(4, "little", signed=True)
                self.assertNotEqual(shifted[pos:pos+4], target[pos:pos+4])
                undone[pos:pos+4] = bytes(4)
                corrupt = bytearray(placed)
                corrupt[pos] ^= 1
                self.assertFalse(compare(corrupt, target, r["relocations"])["relocation_qualified"])
                counts[f["method"]] += 1
            self.assertEqual(undone, raw)
            self.assertEqual(digest(shifted), r["shifted_sha256"])
            self.assertEqual(remaining, r["relocations"])
            self.assertEqual(compare(placed, target, remaining), r["comparison"])
            self.assertEqual(compare(trial, target, unpredicted), r["trial"])
            self.assertEqual(r["trial"]["relocation_qualified"], a not in rejected)
            self.assertEqual(placed == target, not remaining)
            if not remaining:
                exact.append(a)
            self.assertTrue(r["registered"])
            self.assertEqual(w["prior_candidate"], dict(path=str(HERE / "previous.json"), pointer=[i]))
            self.assertEqual(r["previous"], registered)
            self.assertEqual(before[registered]["id"], r["id"])
            self.assertEqual(before[registered]["source"]["body_sha256"], digest(raw))
            self.assertEqual(w["source"]["path"], str(HERE / "placed.bin"))
            self.assertEqual(w["source"]["offset"], off)
            self.assertEqual(w["source"]["body_sha256"], digest(placed))
            self.assertEqual(w["placement"], dict(path=str(HERE / "comparison.json"), pointer=["records", i]))
            self.assertEqual(w.get("relocations"), dict(path=w["placement"]["path"],
                             pointer=["records", i, "relocations"]) if remaining else None)
            registered += 1
            pending += len(remaining)
            initial += sum(x == y for x, y in zip(raw, target, strict=True))
            final += sum(x == y for x, y in zip(placed, target, strict=True))
            off += len(target)
        self.assertEqual((off, len(data), initial, final), (25060, 25060, 24085, 24786))
        self.assertEqual((registered, pending, len(before)), (38, 79, 38))
        self.assertEqual(counts, {"external": 80, "shape": 42, "data": 25, "peer": 39})
        self.assertEqual(exact, [0x2db0e70, 0x4dc29d0, 0x4dca560, 0x4dcae10])
        self.assertEqual(rejected, {0x3ce5ff0: (693, 0x3dba1f0, 0x3dbf930)})


if __name__ == "__main__":
    unittest.main()
