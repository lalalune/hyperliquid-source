"""Replay the mempool events and check complete #115 writer bodies."""
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-mempool-event-reports"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
sys.path.insert(0, str(HERE))
import verify_events as m
import runtime_events as runtime

ref, place = m.r, m.q.place


class MempoolEventReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.doc = doc
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]

    def body(self, r):
        start = r["source_offset"]
        return self.blob[start:start+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_consensus_projection(self):
        data = (HERE / "observed.tsv").read_bytes()
        expected = runtime.expected(data)
        self.assertEqual(len(data), 6033)
        self.assertEqual(len(expected), 9549)
        self.assertEqual(ref.sha(expected),
                         "37d56634f165351d6b6d611b57f00d3906b31d854802393812f8f683b93e5bc2")
        stamps, values = zip(*map(json.loads, expected.splitlines()), strict=True)
        self.assertEqual(set(stamps), {runtime.TIME})
        self.assertEqual(Counter(row[0] for row in values), {
            "register_block": 47, "add_tx": 7, "evicting displaced block": 2,
            "store_block unknown tx hashes": 4,
        })
        outcomes = [row[2] for row in values if row[0] == "register_block"]
        self.assertEqual(Counter(next(iter(obj)) for obj in outcomes),
                         {"Registered": 38, "NotNew": 4, "Equivocation": 5})
        self.assertEqual(sum(obj.get("Registered") is not None for obj in outcomes), 2)
        self.assertEqual([len(row[1]) for row in values if row[0] == "store_block unknown tx hashes"],
                         [1, 1, 2, 1])
        self.assertEqual({len(row[2]) for row in values if row[0] == "add_tx"}, {42})

    def test_corrupt_observations(self):
        data = (HERE / "observed.tsv").read_bytes()
        rows = data.rstrip(b"\n").split(b"\n")
        with self.assertRaisesRegex(ValueError, "trace order"):
            runtime.expected(b"\n".join([rows[1], rows[0], *rows[2:]]) + b"\n")
        with self.assertRaisesRegex(ValueError, "fixture address"):
            runtime.expected(data.replace(b"\t" + b"70"*20, b"\t" + b"71"*20, 1))
        with self.assertRaisesRegex(ValueError, "replacement"):
            runtime.expected(data.replace(b"registered\t-", b"registered\t" + b"00"*32, 1))
        multi, = [row for row in rows if row.startswith(b"H22\tunknown\t")]
        case, kind, first, second = multi.split(b"\t")
        with self.assertRaisesRegex(ValueError, "missing transaction order"):
            runtime.expected(data.replace(multi, b"\t".join([case, kind, second, first])))
        with self.assertRaises(ValueError):
            runtime.expected(b"\n".join(rows[:-1]))

    def test_static_callers(self):
        sites = m.events.callers(ref, m.require)
        self.assertEqual(sites, self.doc["producers"])
        self.assertEqual([(p["row"], p["status"]) for p in sites], [
            (m.LOCAL, "ok"), (m.REMOTE, "added"), (m.REMOTE, "known"),
            (m.EVICT, None), (m.REG, None), (m.MISSING, None),
        ])
        self.assertEqual(len({p["call"] for p in sites}), 6)
        self.assertEqual([p["steps"] for p in sites], [44, 43, 43, 42, 37, 34])
        for site in sites:
            name = site["text"].encode()
            self.assertEqual(ref.read(site["label"], len(name)), name)
            off = site["call"] - site["producer"]
            inst = ref.body(site["producer"])[off:off+5]
            self.assertEqual(ref.destination(inst, site["call"], 1), site["row"])
        for addr, methods in self.doc["tables"].items():
            start = int(addr, 16)
            offsets, _ = m.clock.table_methods(start)
            self.assertEqual([ref.dyn[start+i] for i in offsets], methods)

    def test_variant_dispatch(self):
        table = self.doc["error_map"]
        self.assertEqual(table["start"], m.ERROR)
        self.assertEqual(table["table"], 0x5F0C44)
        target = ref.body(m.ERROR)
        self.assertEqual(table["target_sha256"], ref.sha(target))
        self.assertEqual((table["source_length"], table["target_length"]), (10330, 10646))
        jumps = struct.unpack("<46i", ref.read(table["table"], 184))
        ops = {ins.address: ins for ins in ref.decode(target)}
        self.assertEqual(len(set(jumps)), 46)
        self.assertEqual(len({item["object_offset"] for item in table["labels"]}), 46)
        for tag, (name, jump, item) in enumerate(zip(
                m.error_arms.names(), jumps, table["labels"], strict=True)):
            start = table["table"] + jump
            self.assertEqual((item["tag"], item["name"], item["target"]), (tag, name, start))
            operand = m.error_arms.arm(ops, start-m.ERROR, tag, len(name), m.require)
            self.assertEqual(ref.destination(target, m.ERROR, operand), item["label"])
            self.assertEqual(ref.read(item["label"], len(name)), name.encode())
            with self.assertRaisesRegex(ValueError, "variant length"):
                m.error_arms.arm(ops, start-m.ERROR, tag, len(name)+1, m.require)

    def test_unequal_list(self):
        mismatch = self.doc["unequal"]
        src = (HERE / "unequal.bin").read_bytes()[:mismatch["source_length"]]
        fields = mismatch["fields"]
        sites = mismatch["sites"]
        self.assertEqual(mismatch, m.list_control(src, fields, sites))
        self.assertEqual(len(mismatch["registers"]), 59)
        self.assertEqual(mismatch["nops"], [[203, 13, 3]])
        self.assertEqual([b for b in mismatch["branches"] if b[1] != b[2]], [[87, 123, 125]])
        for bad in (src[:-1], src + b"\x00"):
            with self.assertRaisesRegex(ValueError, "list extents|incomplete decode"):
                m.list_control(bad, fields, sites)
        altered = copy.deepcopy(fields)
        altered[-1]["destination"] += 1
        with self.assertRaisesRegex(ValueError, "list operand"):
            m.list_control(src, altered, sites)
        with self.assertRaisesRegex(ValueError, "list exceptions"):
            m.list_control(src, fields, sites[:-1])
        # A jump to the second reload still uses a valid instruction boundary.
        ops = ref.decode(src)
        branch = ops[87]
        self.assertEqual(branch.size, 6)
        changed = bytearray(src)
        struct.pack_into("<i", changed, branch.address+2, ops[124].address-branch.address-6)
        with self.assertRaisesRegex(ValueError, "list branch target"):
            m.list_control(changed, fields, sites)

    def test_registered_sections(self):
        from byte_progress import load_registry
        data = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        updated = "research/work-items/RE-008-i3926-transaction-lists/keys.json"
        # The additional writer lives in the transaction-list packet's own placement history.
        original = as_registered(data["windows"], HERE.name)
        writers = as_registered(original, "RE-008-i3926-transaction-lists")
        windows = [w for w in writers if w.get("evidence") in (path, updated)]
        self.assertEqual([w["start"] for w in windows], [*m.NEW, m.MISSING, m.ERROR])
        for w in windows:
            a, end = w["start"], w["end"]
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "consensus" if a in (m.RESULT, m.ERROR) else "foundation")
            self.assertIsNone(w.get("dependency"))
            self.assertEqual(end-a, len(ref.body(a)))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            src = w["source"]
            start, size = src["offset"], src["length"]
            self.assertEqual(src["encoding"], "binary")
            for name in (src["path"], path, updated):
                self.assertEqual(data["evidence_sha256"][name], ref.sha((ROOT/name).read_bytes()))
            raw = (ROOT/src["path"]).read_bytes()[start:start+size]
            self.assertEqual(src["body_sha256"], ref.sha(raw))
            self.assertEqual(len(raw), size)
            if a in m.NEW:
                row = self.by_addr[a]
                self.assertEqual(raw, self.body(row))
                self.assertEqual(size, end-a)
                self.assertEqual(w["relocations"],
                                 dict(path=path, pointer=["records", m.NEW.index(a), "relocations"]))
            elif a == m.MISSING:
                self.assertNotIn("comparison_mode", w)
                self.assertEqual((start, size), (0, end-a))
                self.assertEqual(w["relocations"], dict(path=updated, pointer=["records", 0, "relocations"]))
                section, = json.loads((ROOT / updated).read_bytes())["records"]
                self.assertEqual(section["source_body_sha256"], ref.sha(raw))
                self.assertEqual(section["target_body_sha256"], w["target_body_sha256"])
                self.assertTrue(section["comparison"]["relocation_qualified"])
            else:
                self.assertEqual(w["comparison_mode"], "extent-mismatch")
                self.assertNotIn("relocations", w)
                self.assertNotEqual(size, end-a)
                item = self.doc["error_map"]
                self.assertEqual(item["object_sha256"], ref.sha(raw))
                self.assertEqual(item["source_length"], size)

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), [m.LOCAL, m.REMOTE, m.EVICT, m.REG, m.RESULT])
        cursor = sites = fields = 0
        for row in self.rows:
            a = row["start"]
            self.assertEqual(cursor, row["source_offset"])
            src, target = self.body(row), ref.body(a)
            self.assertEqual(row["source_body_sha256"], ref.sha(src))
            self.assertEqual(row["target_body_sha256"], ref.sha(target))
            self.assertEqual(place(src, a, row["relocations"]), target)
            self.assertEqual(row["comparison"], m.p.compare(src, target, row["relocations"]))
            f = image.frame(a)
            self.assertEqual((row["cie"], row["cfa"], row["table"], row["personality"]),
                             (f["cie"].hex(), f["cfa"].hex(), (f["lsda"] or b"").hex(), f["personality"]))
            self.assertEqual(row["sites"], [list(s) for s in f["sites"] or []])
            sites += len(row["sites"])
            fields += len(row["relocations"])
            cursor += len(src)
        self.assertEqual(cursor, len(self.blob))
        self.assertEqual((cursor, fields, sites), (6874, 135, 24))

    def test_mutate_all_bytes_and_extents(self):
        for row in self.rows:
            a, fields = row["start"], row["relocations"]
            raw, want = self.body(row), ref.body(a)
            for trial in (raw[:-1], raw + b"\0"):
                with self.assertRaises(ValueError):
                    place(trial, a, fields)
            for i in range(len(raw)):
                trial = bytearray(raw)
                trial[i] ^= 1
                try:
                    placed = place(trial, a, fields)
                except ValueError:
                    continue
                self.assertNotEqual(placed, want, (hex(a), i))

    def test_altered_fields(self):
        for row in self.rows:
            src = self.body(row)
            for i in range(len(row["relocations"])):
                for key in ("offset", "width", "kind", "role", "addend", "destination"):
                    bad = copy.deepcopy(row["relocations"])
                    if key == "role":
                        bad[i][key] += "?"
                    else:
                        bad[i][key] ^= 1
                    with self.assertRaises(ValueError):
                        place(src, row["start"], bad)


if __name__ == "__main__":
    unittest.main()
