"""Check mempool snapshots and check complete #115 writer bodies."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-mempool-size-record"
sys.path.insert(0, str(HERE))
import verify_sizes as m
import observe

ref, place = m.r, m.q.place


class MempoolSizes(unittest.TestCase):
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

    def test_public_state_method(self):
        import tempfile
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            subprocess.run(["cargo", "+1.95.0", "test", "--locked", "--offline", "-j2",
                            "--manifest-path", observe.VOTE/"Cargo.toml", "--test", "size_stats",
                            "--target-dir", tmp, "--message-format=short"], cwd=ROOT, check=True)

    def test_record_order(self):
        data = (HERE / "observed.tsv").read_bytes()
        self.assertEqual(ref.sha(data), "c2b2afa5a69e0b8a37fc2e183861ede8dc10f616c265ec266941d2a45285d7cc")
        raw = observe.expected(data)
        self.assertEqual(ref.sha(raw), "3830533a785130f870c73e93b687724cde6bc5e73c5b63e8a9527f9be455a34e")
        rows = {}
        empty = ties = 0
        for line, output in zip(data.decode().splitlines(), raw.splitlines(), strict=True):
            step = line.split("\t")[0]
            stamp, (title, stats, items) = json.loads(output)
            self.assertEqual((stamp, title), (observe.TIME, "Size stats"))
            self.assertEqual([name for name, _ in stats], list(observe.COLUMNS))
            self.assertEqual(stats[1][1], len(items))
            self.assertEqual(stats[-1][1], 0)
            self.assertEqual(items, sorted(items, key=lambda item: (item[1], item[0])))
            empty += not items
            ties += len(set(t for _, t in items)) < len(items)
            rows[step] = [value for _, value in stats], items
        self.assertEqual((len(rows), empty, ties), (321, 254, 28))
        self.assertEqual(rows["H05"][0], [0, 5, 1, 1, 0, 0])
        self.assertEqual(rows["H16"][0], [4, 2, 0, 2, 3, 0])
        self.assertEqual([key for key, _ in rows["H05"][1]],
                         ["0x"+observe.fixture_key(t) for t in ["x1", "x3", "x2", "t1", "t2"]])
        self.assertEqual([key[:8] for key, _ in rows["I10"][1]],
                         ["0x1869d2", "0xd4ab5e", "0xdfff55", "0xfa0684"])

    def test_bad_reports(self):
        data = (HERE / "observed.tsv").read_bytes()
        row, = [line for line in data.splitlines() if line.startswith(b"H05\t")]
        parts = row.split(b"\t")
        for i in range(1, 7):
            trial = parts[:]
            trial[i] = str(int(parts[i])+1).encode()
            with self.assertRaises(ValueError):
                observe.expected(data.replace(row, b"\t".join(trial)))
        fields = parts[-1].split(b",")
        changed = fields[:]
        changed[0], changed[1] = fields[1], fields[0]
        for broken in (changed, fields[:-1], fields+[fields[0]], [fields[0]+b"0", *fields[1:]]):
            trial = b"\t".join(parts[:-1]+[b",".join(broken)])
            with self.assertRaises(ValueError):
                observe.expected(data.replace(row, trial))

    def test_counts_and_gate_order(self):
        self.assertEqual(m.size_paths.callers(ref, m.require), self.doc["paths"])
        path, = self.doc["paths"]
        self.assertEqual(path["labels"], ["Size stats", *observe.COLUMNS])
        self.assertEqual(path["instructions"], 88)
        self.assertEqual(m.q.GOALS[m.GATHER].count(m.NEXT), 2)
        self.assertEqual(m.q.GOALS[m.WRITER].count(m.COUNT), 6)
        self.assertEqual(m.q.GOALS[m.WRITER].count(m.COPY), 6)
        self.assertEqual(m.q.GOALS[m.WRITER].count(m.TIME), 3)
        self.assertEqual(m.q.GOALS[m.WRITER].count(m.q.HEX), 2)
        self.assertEqual(m.q.GOALS[m.WRITER].count(m.ESC), 9)
        self.assertEqual(len(ref.body(m.SHORT)), 246)
        self.assertEqual(len(ref.body(m.LONG)), 276)

    def test_writer_control(self):
        row = self.doc["unequal"]
        raw = (HERE / "writer.bin").read_bytes()
        self.assertEqual((len(raw), len(ref.body(m.WRITER))), (5204, 5102))
        self.assertEqual(row, m.unequal_writer(raw, row["fields"], row["sites"]))
        self.assertEqual((len(row["branches"]), len(row["fields"]), len(row["sites"])), (157, 100, 20))
        self.assertEqual(len(row["registers"]), 240)
        self.assertIn([494, 567, 574], row["branches"])
        self.assertEqual(len(m.INSERT)-len(m.SKIP), 27)
        ops = ref.decode(raw)
        for i in (134, 145, 459, 470, 485, 501, 505, 506, 857, 1138):
            trial = bytearray(raw)
            op = ops[i]
            trial[op.address+op.size-1] ^= 1
            with self.assertRaises((ValueError, KeyError)):
                m.unequal_writer(bytes(trial), row["fields"], row["sites"])
        with self.assertRaises(ValueError):
            m.unequal_writer(raw, row["fields"], row["sites"][:-1])
        for i in range(len(row["fields"])):
            bad = copy.deepcopy(row["fields"])
            bad[i]["destination"] ^= 1
            with self.assertRaises(ValueError):
                m.unequal_writer(raw, bad, row["sites"])

    def test_registered_sections(self):
        from byte_progress import load_registry
        data = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        # The collector remains in this packet. The line now has an aligned
        # comparison. The original unequal body is still checked above.
        current = HERE.parent / "RE-008-i3926-clocked-counts/records.json"
        active = current.relative_to(ROOT).as_posix()
        windows = []
        for w in data["windows"]:
            cur = w
            while cur and cur.get("evidence") not in (path, active):
                cur = cur.get("prior_candidate")
            if cur:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (cur["start"], cur["end"], cur["target_body_sha256"]))
                windows.append(cur)
        self.assertEqual([w["start"] for w in windows], [*m.NEW, m.WRITER])
        for w in windows:
            a, end = w["start"], w["end"]
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "consensus" if a == m.GATHER else "foundation")
            self.assertNotIn("dependency", w)
            self.assertEqual(end-a, len(ref.body(a)))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            src = w["source"]
            start, size = src["offset"], src["length"]
            self.assertEqual(src["encoding"], "binary")
            for name in (src["path"], w["evidence"]):
                self.assertEqual(data["evidence_sha256"][name], ref.sha((ROOT/name).read_bytes()))
            raw = (ROOT/src["path"]).read_bytes()[start:start+size]
            self.assertEqual(src["body_sha256"], ref.sha(raw))
            self.assertEqual(len(raw), size)
            if a in m.NEW:
                self.assertEqual(w["evidence"], path)
                row = self.by_addr[a]
                self.assertEqual(raw, self.body(row))
                self.assertEqual(size, end-a)
                self.assertEqual(w["relocations"],
                                 dict(path=path, pointer=["records", m.NEW.index(a), "relocations"]))
            else:
                self.assertEqual(w["evidence"], active)
                self.assertNotIn("comparison_mode", w)
                self.assertEqual(w["relocations"], dict(path=active, pointer=["records", 0, "relocations"]))
                self.assertEqual(size, end-a)
                item, = json.loads(current.read_bytes())["records"]
                self.assertEqual(item["source_body_sha256"], ref.sha(raw))
                self.assertEqual(item["target_body_sha256"], w["target_body_sha256"])
                historic = self.doc["unequal"]
                self.assertNotEqual(historic["source_length"], size)
                self.assertEqual(historic["source_sha256"], ref.sha((HERE / "writer.bin").read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), [m.GATHER])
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
        self.assertEqual((cursor, fields, sites), (792, 8, 3))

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
