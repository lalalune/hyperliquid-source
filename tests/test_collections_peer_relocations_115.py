"""Independently check Rust reference placement against node #115 and the original five censuses."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from byte_progress import load_registry
from elf_index import sections
from fde_extents import fde_extents
from replaced_rows import DEPENDENCY_WAVES, ReplacedRows, unfilled

PACKET = Path("research/work-items/RE-002-node115-collections-peer-relocations")
# Later recorded dependency retags (defining crate of the recorded symbol); extents and bytes are unchanged.
RETAGS = PACKET.parent / "RE-002-node115-alloc-owner-corrections-6/owners.json"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def band(a):
    return 0 if a < 0x2e00000 else 1 if a < 0x4700000 else 2
# RE-002-node115-tokio-alloy-trie-link identified the owner of this window.
RELABELLED = {0x144BD00: "HashBuilder drop glue from alloy-genesis (0x144bd00)"}


class CollectionReferences(unittest.TestCase):
    def test_reconstruct_from_disjoint_functions(self):
        def load(name):
            return (ROOT / PACKET / name).read_bytes()

        report = json.loads(load("comparison.json"))
        previous = json.loads(load("previous.json"))
        placed, failed = load("placed.bin"), load("rejected.bin")
        self.assertEqual((digest(placed), digest(failed)), (report["placed_sha256"], report["rejected_sha256"]))
        db = load_registry(ROOT)
        # Each row as it was before the dependency waves filled its relocation fields from node #115;
        # the wave packets' own tests recompare the filled bodies.
        windows = [unfilled(w, DEPENDENCY_WAVES) for w in db["windows"]]
        live = {w["start"]: w for w in windows if w["target"] == "node115"}
        retags = {c["id"]: c for c in json.loads((ROOT / RETAGS).read_bytes())["corrections"]}
        retagged = set()
        # Replay the original predictions for the deque and tree candidates,
        # including failures later resolved by whole-function comparisons.
        for name, count, peers in (
                ("deque", 159, 132), ("drop", 270, 45), ("vec", 214, 165),
                ("clone", 85, 55), ("edit", 100, 48), ("balance", 20, 10)):
            packet = PACKET.parent / f"RE-002-node115-hashbrown-collections-{name}-link"
            claim = packet / "linked-comparison.json"
            rows = json.loads((ROOT / claim).read_bytes())["records"]
            self.assertEqual(len(rows), count)
            restored = 0
            for row in rows:
                a = int(row["id"].rsplit("-", 1)[1], 16)
                w = live[a]
                prior = w["prior_candidate"]
                self.assertEqual(w["id"], row["id"])
                self.assertEqual(w["evidence"], str(claim))
                self.assertEqual(w["source"]["body_sha256"], row["sha256"])
                self.assertEqual(w["target_body_sha256"], row["sha256"])
                self.assertIsNone(w.get("relocations"))
                for key in ("id", "start", "end", "component", "dependency", "label", "target_body_sha256"):
                    if key == "dependency" and w["id"] in retags:
                        c = retags[w["id"]]
                        self.assertEqual((c["start"], c["end"]), (hex(w["start"]), hex(w["end"])))
                        self.assertEqual((prior[key], w[key]), (c["from"], c["to"]))
                        retagged.add(w["id"])
                        continue
                    self.assertEqual(w[key], prior[key])
                if prior["evidence"] == str(PACKET / "comparison.json"):
                    restored += 1
                elif prior["evidence"].endswith("RE-002-node115-btree-strides/linked-comparison.json"):
                    self.assertEqual(name, "edit")
                    self.assertIn(a, (0x35B4B90, 0x4D1BA20))
                    self.assertTrue(prior["relocations"])
                    self.assertEqual(prior["prior_candidate"]["source"]["body_sha256"], row["unlinked_sha256"])
                else:
                    self.assertEqual(prior["source"]["body_sha256"], row["unlinked_sha256"])
                live[a] = prior
            self.assertEqual(restored, peers)
        self.assertEqual(retagged, {"node115-coll-w12-5ca8b10"})
        superseded = []
        for a, w in live.items():
            prior = w.get("prior_candidate", {})
            if prior.get("evidence") != str(PACKET / "comparison.json"):
                continue
            for key in ("id", "start", "end", "component", "dependency", "label", "target_body_sha256"):
                self.assertEqual(w[key], RELABELLED.get(a, prior[key]) if key == "label" else prior[key])
            self.assertTrue(prior["relocations"])
            self.assertIsNone(w.get("relocations"))
            self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
            superseded.append(a)
            live[a] = prior
        # Each one is checked above; later linked bodies only add to them.
        self.assertGreaterEqual(len(superseded), 836)
        self.assertTrue({0x243A180, 0x243AB00, 0x26B56D0, 0x29F2270, 0x29F48D0, 0x2ABDA90, 0x2AC6F60}
                        <= set(superseded))
        self.assertTrue({0x1C64F90, 0x34B0ED0, 0x1CB9350, 0x34C8530, 0x351B730, 0x4C7F7F0,
                         0x5C4E660, 0x5C4E900}
                        <= set(superseded))
        # Later placements also completed disjoint witnesses and unchanged trials.
        # Rebuild their original input using the same compiler archive and mask.
        checker = ReplacedRows(ROOT, db)
        candidates = {a for a, _, _, _ in report["witnesses"]}
        candidates.update(r["start"] for r in report["unchanged"])
        for a in candidates:
            w = live[a]
            prior = w.get("prior_candidate", {})
            if prior.get("evidence") in report["sources"]:
                if w.get("relocations"):
                    # A later packet placed some fields only; its stored body must still compare.
                    checker.compare(w)
                else:
                    self.assertEqual(w["target_body_sha256"], w["source"]["body_sha256"])
                unlinked = w.copy()
                unlinked.update(unlinked.pop("prior_candidate"))
                self.assertEqual(unlinked["start"], a)
                self.assertEqual(unlinked["end"], w["end"])
                self.assertEqual(unlinked["target_body_sha256"], w["target_body_sha256"])
                self.assertTrue(unlinked["relocations"])
                live[a] = unlinked
        original = dict(live)
        retagged_previous = set()
        for i, w in enumerate(previous):
            a = w["start"]
            self.assertEqual(live[a]["prior_candidate"], dict(path=str(PACKET / "previous.json"), pointer=[i]))
            for k in ("id", "start", "end", "component", "dependency", "label", "target_body_sha256"):
                if k == "dependency" and w["id"] in retags:
                    c = retags[w["id"]]
                    self.assertEqual((c["start"], c["end"]), (hex(w["start"]), hex(w["end"])))
                    self.assertEqual((w[k], live[a][k]), (c["from"], c["to"]))
                    retagged_previous.add(w["id"])
                    continue
                self.assertEqual(w[k], live[a][k])
            original[a] = w
        self.assertEqual(retagged_previous, {"node115-coll-w12-5ca92d0"})
        for name in ("comparison.json", "previous.json", "placed.bin"):
            self.assertEqual(db["evidence_sha256"][str(PACKET / name)], digest(load(name)))
        sources = {}
        for path, pin in report["sources"].items():
            data = (ROOT / path).read_bytes()
            self.assertEqual(pin, db["evidence_sha256"][path])
            self.assertEqual(digest(data), pin)
            sources[path] = json.loads(data) if path.endswith(".json") else data
        self.assertEqual(len(sources), 10)
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(digest(node), NODE)
        self.assertEqual(report["target_sha256"], NODE)
        text, = [s for s in sections(node) if s["name"] == ".text"]
        frames = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}

        def target(a, fde, pin):
            w = original[a]
            self.assertEqual((frames[a]["end"], frames[a]["fde"]), (w["end"], fde))
            pos = a - text["address"] + text["offset"]
            body = node[pos:pos + w["end"] - a]
            self.assertEqual(digest(body), pin)
            self.assertEqual(pin, w["target_body_sha256"])
            return body

        # Two later copies reuse a compiler body of these censuses. Neither FDE
        # was in the census at 725a13736b03. Check their own placements before
        # reconstructing the original disjoint partition. The copy search may
        # name another donor on a rerun, so read the donor from the record and
        # compare it, like the copy, with the compiler bodies pinned above.
        strict = str(PACKET.parent / "RE-001-node115-exact-copy-registration/strict.json")
        archive = str(PACKET.parent / "RE-001-node115-exact-copy-archive/records.json")
        data = (ROOT / strict).read_bytes()
        self.assertEqual(digest(data), db["evidence_sha256"][strict])
        copies = json.loads(data)
        self.assertEqual(copies["target_sha256"], NODE)
        witness_refs = {a: refs for a, _, _, refs in report["witnesses"]}
        by_id = {w["id"]: w for w in windows if w["target"] == "node115"}
        rows = ReplacedRows(ROOT, db)

        def shape(fields):
            return tuple((f["offset"], f.get("kind", f.get("type")), f["addend"]) for f in fields)

        def unlinked(body, fields):
            body = bytearray(body)
            for pos, _, _ in fields:
                body[pos:pos+4] = bytes(4)
            return digest(body)

        def referents(a, body, fields):
            return [a + pos - addend + struct.unpack_from("<i", body, pos)[0] for pos, _, addend in fields]

        compiled = set()
        for w in original.values():
            ref = w.get("relocations")
            if w["source"]["path"] in sources and ref and ref["path"] in sources:
                key, idx, name = ref["pointer"]
                compiled.add((w["end"] - w["start"], w["source"]["body_sha256"], shape(sources[ref["path"]][key][idx][name])))

        def check_copy(a, fde, row, w):
            donor, size = row["twin_start"], row["end"] - row["start"]
            self.assertEqual((row["start"], row["end"], row["bytes"]), (a, w["end"], w["end"] - a))
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "rust-core"))
            fields = shape(row["relocations"])
            self.assertEqual({f["width"] for f in row["relocations"]}, {4})
            # The donor is another registered function of the same extent and owner.
            peer = by_id[row["twin"]]
            self.assertNotEqual(donor, a)
            self.assertEqual((peer["start"], peer["end"]), (donor, donor + size))
            self.assertEqual((peer["component"], peer["dependency"]), ("foundation", "rust-core"))
            keys = ("path", "offset", "body_sha256")
            peer = rows.pinned(peer, lambda x: [x["source"].get(k) for k in keys] == [row["source"].get(k) for k in keys])
            rows.compare(peer)
            self.assertEqual(row["source"], dict(peer["source"], length=size))
            self.assertEqual(row["source"]["body_sha256"], row["source_body_sha256"])
            # Copy, donor and both stored bodies are one census body outside its own reference fields.
            body = target(a, fde, row["target_body_sha256"])
            other = target(donor, frames[donor]["fde"], peer["target_body_sha256"])
            stored = [(ROOT / s["path"]).read_bytes()[s["offset"]:s["offset"] + size] for s in (row["source"], w["source"])]
            self.assertEqual([digest(s) for s in stored], [row["source_body_sha256"], w["source"]["body_sha256"]])
            for data in (body, other, *stored):
                self.assertIn((size, unlinked(data, fields), fields), compiled)
            self.assertEqual(len({unlinked(data, fields) for data in (body, other, *stored)}), 1)
            old = referents(donor, other, fields)
            self.assertEqual(old, witness_refs.get(donor, old))
            self.assertEqual([[pos, "c" if kind == 4 else "d", x, y] for (pos, kind, _), x, y
                              in zip(fields, old, referents(a, body, fields), strict=True)], row["referents"])

        for a, fde in ((0x5BD0470, 0x13C7F30), (0x4529A30, 0xECCDDC)):
            # Record order can change as the exact-copy census grows. Identify
            # the unique target, then still check its live relocation pointer.
            matches = [(i, r) for i, r in enumerate(copies["records"]) if r["start"] == a]
            self.assertEqual(len(matches), 1)
            index, row = matches[0]
            owners = [w for w in windows if w["target"] == "node115"
                      and w["start"] < row["end"] and a < w["end"]]
            self.assertEqual(len(owners), 1)
            self.assertEqual(owners[0], original[a])
            # A better body may replace this copy. It keeps the copy's row. When a rerun has put a record for another body at
            # that index, the row's own record is in the archive.
            w = rows.pinned(original[a], lambda x: x["evidence"] in (strict, archive))
            self.assertEqual(w["id"], f"node115-xcopy-{a:x}")
            if w["evidence"] == strict:
                self.assertEqual(w["relocations"], dict(path=strict, pointer=["records", index, "relocations"]))
            else:
                key, i, name = w["relocations"]["pointer"]
                self.assertEqual((w["relocations"]["path"], key, name), (archive, "records", "relocations"))
                old = rows.record(dict(path=archive, pointer=[key, i]))
                self.assertEqual([old[k] for k in ("id", "start", "end", "target_body_sha256", "source_body_sha256")],
                                 [w[k] for k in ("id", "start", "end", "target_body_sha256")] + [w["source"]["body_sha256"]])
                self.assertEqual(shape(old["relocations"]), shape(row["relocations"]))
                rows.compare(w)
            if w is original[a]:
                self.assertEqual(w["source"], row["source"])
            check_copy(a, fde, row, w)
            for key, wrong in (("twin_start", row["twin_start"] + 16), ("twin", w["id"]), ("end", row["end"] - 1),
                               ("source", dict(row["source"], offset=row["source"]["offset"] + 1)),
                               ("source_body_sha256", digest(b"")), ("target_body_sha256", digest(b"")),
                               ("relocations", row["relocations"][1:]), ("referents", row["referents"][1:])):
                with self.assertRaises((AssertionError, KeyError), msg=key):
                    check_copy(a, fde, dict(row, **{key: wrong}), w)
            del original[a]

        templates = {}
        groups = defaultdict(set)
        for a, w in original.items():
            s = w["source"]
            if w["id"].startswith("node115-fde-twin-"):
                continue  # RE-001 foundation FDE twins reuse these sources but carry their own relocations
            if s["path"] not in sources or w.get("dependency") not in ("rust-core", "rust-alloc"):
                continue
            ref = w["relocations"]
            if not ref:
                continue
            key, idx, fields = ref["pointer"]
            r = sources[ref["path"]][key][idx]
            self.assertEqual((a, w["end"], fields), (r["start"], r["end"], "relocations"))
            raw = sources[s["path"]][s["offset"]:s["offset"] + w["end"] - a]
            self.assertEqual(digest(raw), s["body_sha256"])
            self.assertEqual(digest(raw), r["source_body_sha256"])
            shape = tuple((f["offset"], f.get("kind", f.get("type")), f["addend"]) for f in r[fields])
            if shape:
                templates[a] = raw, shape
                groups[raw, shape].add(a)
        witnesses = {}
        for a, fde, pin, refs in report["witnesses"]:
            body = bytearray(target(a, fde, pin))
            raw, fields = templates[a]
            calculated = []
            for pos, _, addend in fields:
                calculated.append(a + pos - addend + int.from_bytes(body[pos:pos+4], "little", signed=True))
                body[pos:pos+4] = bytes(4)
            self.assertEqual(body, raw)
            self.assertEqual(refs, calculated)
            witnesses[a] = calculated
        trials = sorted(report["records"] + report["unchanged"], key=lambda r: r["start"])
        scored = {r["start"] for r in trials}
        self.assertEqual((len(groups), len(witnesses), len(scored), len(trials)), (442, 591, 2130, 2130))
        self.assertFalse(scored.intersection(witnesses))
        self.assertEqual(scored.union(witnesses), templates.keys())
        for a, b in zip(sorted(templates), sorted(templates)[1:]):
            self.assertLessEqual(frames[a]["end"], b)

        translations = defaultdict(lambda: defaultdict(list))
        for (_, shape), members in groups.items():
            seeds = members.intersection(witnesses)
            first = {min(s) for j in range(3) if len(s := {a for a in members if band(a) == j}) >= 2}
            self.assertEqual(seeds, first or {min(members)})
            for a, b in permutations(seeds, 2):
                if band(a) != band(b):
                    for i, (pos, kind, _) in enumerate(shape):
                        translations[band(a), band(b), kind, witnesses[a][i]][witnesses[b][i]].append([a, b, pos])
        self.assertEqual(report["translations"], [[list(k), [[v, sorted(pairs)] for v, pairs in sorted(d.items())]]
                                                   for k, d in sorted(translations.items())])

        offset = rejected = registered = exact = size = gained = 0
        accepted, remaining = Counter(), Counter()
        local = []
        for r in trials:
            a, b = r["start"], r["peer"]
            raw, shape = templates[a]
            self.assertEqual(b, min(groups[raw, shape].intersection(witnesses),
                                    key=lambda x: (band(a) != band(x), abs(a-x), x)))
            self.assertEqual((r["id"], r["end"], r["unlinked_sha256"]),
                             (original[a]["id"], frames[a]["end"], digest(raw)))
            planned = []
            for (pos, kind, _), x in zip(shape, witnesses[b], strict=True):
                seen = translations.get((band(b), band(a), kind, x), {})
                dest = next(iter(seen)) if len(seen) == 1 else (a if x == b else x)
                y = x + a - b
                if (kind == 4 and 0 < abs(x-b) < 4096 and x in frames and y in frames
                        and frames[x]["end"] - x == frames[y]["end"] - y):
                    local.append([a, b, pos, dest, x, y, frames[y]["end"]-y])
                    dest = y
                planned.append(dest)
            self.assertEqual(planned, r["destinations"])
            body = target(a, r["fde"], r["target_body_sha256"])
            n = len(body)
            trial, final, residual = bytearray(raw), bytearray(raw), []
            for (pos, kind, addend), d in zip(shape, planned, strict=True):
                disp = d + addend - a - pos
                field = struct.pack("<i", disp)
                self.assertEqual(raw[pos:pos+4], bytes(4))
                trial[pos:pos+4] = field
                if field == body[pos:pos+4]:
                    self.assertNotEqual(struct.pack("<i", disp+8), body[pos:pos+4])
                    final[pos:pos+4] = field
                    accepted[kind] += 1
                else:
                    residual.append(dict(offset=pos, width=4, kind=kind, addend=addend))
                    remaining[kind] += 1
            self.assertEqual(residual, r["relocations"])
            self.assertEqual((r["source_offset"], placed[offset:offset+n]), (offset, final))
            self.assertEqual((r["trial_sha256"], r["source_body_sha256"]), (digest(trial), digest(final)))
            for key, data in (("trial", trial), ("raw", final)):
                self.assertEqual([i for i in range(n) if data[i] != body[i]], r[key + "_difference_offsets"])
            before, after = [sum(x == y for x, y in zip(data, body, strict=True)) for data in (raw, final)]
            self.assertEqual((before, after), (r["before_raw_equal_bytes"], r["raw_equal_bytes"]))
            if residual:
                self.assertEqual((r["rejected_offset"], failed[rejected:rejected+n]), (rejected, trial))
                self.assertLess(after, n)
                rejected += n
            else:
                self.assertEqual(body, final)
                self.assertIsNone(r["rejected_offset"])
                exact += 1
                size += n
            if after > before:
                self.assertEqual(r["prior_index"], registered)
                self.assertEqual(previous[registered], original[a])
                self.assertEqual(live[a]["source"], dict(path=str(PACKET / "placed.bin"), encoding="binary",
                                                         offset=offset, length=n, body_sha256=digest(final)))
                self.assertEqual(live[a]["evidence"], str(PACKET / "comparison.json"))
                self.assertEqual(live[a]["relocations"], dict(path=live[a]["evidence"],
                                 pointer=["records", registered, "relocations"]) if residual else None)
                self.assertEqual(report["records"][registered], r)
                registered += 1
            else:
                self.assertIsNone(r["prior_index"])
                self.assertEqual(raw, final)
                self.assertEqual(live[a], original[a])
            offset += n
            gained += after - before
        self.assertEqual(local, report["local_calls"])
        self.assertEqual((len(local), offset, rejected), (20, len(placed), len(failed)))
        self.assertEqual(accepted, {2: 703, 4: 2128, 9: 7689})
        self.assertEqual(remaining, {2: 134, 4: 2496, 9: 178})
        self.assertEqual((len(previous), registered, exact, size, gained), (1900, 1900, 456, 125367, 39487))


if __name__ == "__main__":
    unittest.main()
