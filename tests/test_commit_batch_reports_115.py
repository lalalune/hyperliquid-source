"""Replay the commit events and check complete #115 writer bodies."""
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-commit-batch-reports"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
sys.path.insert(0, str(HERE))
import verify_batch as m
import observe

ref, place = m.r, m.q.place


class CommitBatchReports(unittest.TestCase):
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

    def test_report_order(self):
        data = (HERE / "observed.tsv").read_bytes()
        expected = observe.expected(data)
        self.assertEqual(ref.sha(expected),
                         "d48599fdee746e9e533722e2cd39270cab093341df210e41e53ed37462494434")
        self.assertEqual((len(data), len(expected)), (5007, 6803))
        reports = {}
        for raw, line in zip(data.decode("ascii").splitlines(), expected.splitlines(), strict=True):
            step, kind, *_ = raw.split("\t")
            stamp, fields = json.loads(line)
            self.assertEqual(stamp, observe.TIME)
            self.assertNotIn((step, kind), reports)
            reports[step, kind] = fields
        self.assertEqual(Counter(k for _, k in reports), {"commit": 9, "sizes": 9, "prune": 9,
                                                         "expired": 2})

        def keys(names):
            return ["0x"+observe.fixture_key(label) for label in names.split()]

        self.assertEqual(reports["H16", "commit"], [
            "committed", "block hashes", keys("b2 b1"), "tx hashes", keys("t2 u1 t1 t3")])
        self.assertEqual(reports["H16", "sizes"][1], [
            [keys("b2")[0], {"n_bytes": 700, "weight": 190}],
            [keys("b1")[0], {"n_bytes": 300, "weight": 170}]])
        self.assertEqual(reports["G29", "prune"], ["dropping blocks", keys("b5 b4t b6")])
        self.assertEqual(reports["I26", "expired"][1][0][0], "2026-12-16T00:01:40.050")
        self.assertEqual(reports["F12", "commit"][4], [])
        self.assertEqual(reports["I19", "sizes"][1][0][1], {"n_bytes": 230, "weight": 3})

    def test_wrong_trace_fields(self):
        raw = (HERE / "observed.tsv").read_bytes()
        rows = raw.splitlines(keepends=True)
        for old, new in ((b":700:190", b":190:700"), (b":100:50000000", b":100:50000001"),
                         (b"F12\tcommit", b"F12\tprune"), (b"I19\tsizes", b"I26\tsizes")):
            self.assertIn(old, raw)
            with self.assertRaisesRegex(ValueError, "projection differs"):
                observe.expected(raw.replace(old, new, 1))
        first, = [r for r in rows if r.startswith(b"F12\tcommit")]
        prefix, kind, blocks, last = first.split(b"\t")
        swapped = b"\t".join((prefix, kind, b",".join(blocks.split(b",")[::-1]), last))
        with self.assertRaisesRegex(ValueError, "projection differs"):
            observe.expected(raw.replace(first, swapped))
        with self.assertRaises(ValueError):
            observe.expected(b"".join(rows[:-1]))

    def test_callers_and_sequence_boundaries(self):
        paths = m.commit_paths.callers(ref, m.require)
        self.assertEqual(paths, self.doc["paths"])
        self.assertEqual([row["steps"] for row in paths], [46, 33, 36, 36])
        self.assertEqual([row["writer"] for row in paths],
                         [m.COMMIT, m.SIZES, m.EXPIRE, m.PRUNE])
        self.assertEqual([d["offset"] for d in paths[0]["labels"]], [40, 56, 72])
        # First and subsequent members use the same 32-byte formatter.
        self.assertEqual([f["destination"] for f in self.by_addr[m.LIST]["relocations"]][:2],
                         [m.RAW, m.RAW])
        self.assertEqual(m.q.GOALS[m.SIZES].count(m.WEIGHT), 2)
        self.assertEqual(m.q.GOALS[m.EXPIRE].count(m.TIME), 3)
        self.assertEqual(m.q.GOALS[m.WEIGHT][:4], [0x617307, m.NUMBER, 0x61730E, m.NUMBER])
        for addr, line in ((0x6433BE0, 510), (0x6433BF8, 524)):
            size, actual, col = struct.unpack("<QII", ref.read(addr+8, 16))
            self.assertEqual((actual, col), (line, 42))
            self.assertTrue(ref.read(ref.dyn[addr], size).endswith(b"src/ser.rs"))

    def test_long_tuple_remains_unequal(self):
        row = self.doc["unequal"]
        raw = (HERE / "long_tuple.bin").read_bytes()
        self.assertEqual(len(raw), 1875)
        self.assertEqual(len(ref.body(m.COMMIT)), 1876)
        self.assertEqual(row, m.unequal_commit(raw, row["fields"], row["sites"]))
        self.assertEqual((len(row["branches"]), len(row["fields"]), len(row["sites"])), (57, 36, 8))
        self.assertEqual(len(row["registers"]), 10)
        wrong = copy.deepcopy(row["fields"])
        wrong[4]["destination"] += 1
        with self.assertRaisesRegex(ValueError, "commit operand"):
            m.unequal_commit(raw, wrong, row["sites"])
        with self.assertRaisesRegex(ValueError, "exception ranges"):
            m.unequal_commit(raw, row["fields"], row["sites"][:-1])
        changed = bytearray(raw)
        op = ref.decode(raw)[51]
        # Change the length reload, keeping the instruction width.
        changed[op.address+op.size-1] ^= 1
        with self.assertRaisesRegex(ValueError, "reloads"):
            m.unequal_commit(changed, row["fields"], row["sites"])

    def test_registered_sections(self):
        from byte_progress import load_registry
        data = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        updated = "research/work-items/RE-008-i3926-transaction-lists/commit.json"
        # The additional writer lives in the transaction-list packet's own placement history.
        original = as_registered(data["windows"], HERE.name)
        writers = as_registered(original, "RE-008-i3926-transaction-lists")
        windows = [w for w in writers if w.get("evidence") in (path, updated)]
        self.assertEqual([w["start"] for w in windows], [*m.NEW, m.COMMIT])
        for w in windows:
            a, end = w["start"], w["end"]
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w.get("dependency"), "vendored-crates" if a == m.LIST else None)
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
            else:
                self.assertEqual(a, m.COMMIT)
                self.assertNotIn("comparison_mode", w)
                self.assertEqual((start, size), (0, end-a))
                self.assertEqual(w["relocations"], dict(path=updated, pointer=["records", 0, "relocations"]))
                section, = json.loads((ROOT / updated).read_bytes())["records"]
                self.assertEqual(section["source_body_sha256"], ref.sha(raw))
                self.assertEqual(section["target_body_sha256"], w["target_body_sha256"])
                self.assertTrue(section["comparison"]["relocation_qualified"])

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), [m.PRUNE, m.SIZES, m.EXPIRE, m.LIST])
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
        self.assertEqual((cursor, fields, sites), (5692, 107, 22))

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
