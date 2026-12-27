"""Replay requests and expiry and check complete #115 writer bodies."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-request-range-reports"
sys.path.insert(0, str(HERE))
import verify_ranges as m
import observe

ref, place = m.r, m.q.place


class RequestRangeReports(unittest.TestCase):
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
        self.assertEqual(ref.sha(data), "f2a5a637166dd825973e4606ec185c1d81efd2fa37022af687c7cd1c6f75964f")
        output = observe.expected(data)
        self.assertEqual(ref.sha(output), "ce7db8a71dc55981ecd9b34ca83d6fc73439cbb19297572f27fefb49993f214c")
        rows = [json.loads(line) for line in output.splitlines()]
        self.assertEqual(len(rows), 383)
        first, retry = [r[1] for r in rows[124:126]]
        self.assertEqual(first[0], "Making request")
        self.assertEqual(first[1]["after_round"], 63)
        self.assertEqual(first[2], ["Propose"])
        self.assertEqual(retry[1]["after_round"], 2**64-64)
        self.assertEqual(retry[1]["until_block_hash"], first[1]["until_block_hash"])
        self.assertEqual(retry[2], list(observe.REASONS))
        empty, pending, completed, fresh = [r[1] for r in rows[126:130]]
        self.assertEqual(empty, ["Pruned rpc request throttle", 0, 0, []])
        self.assertEqual(pending[1:], [1, 0, [{"after_round": 0, "until_block_hash": "0x"+"00"*32}]])
        self.assertEqual(completed[1:], [1, 0, []])
        self.assertEqual(fresh[1:], [1, 1, []])
        large = rows[-1][1]
        self.assertEqual(large[:3], ["Pruned rpc request throttle", 129, 0])
        self.assertEqual([q["after_round"] for q in large[3]], [2**64-1-i for i in range(129)])
        keys = [q["until_block_hash"] for q in large[3]]
        self.assertEqual(keys, sorted(set(keys)))
        self.assertEqual(keys[1], "0x"+"00"*31+"01")

    def test_invalid_observations(self):
        data = (HERE / "observed.tsv").read_bytes()
        for start, replacement in [(b"\t012345\n", b"\t012354\n"),
                                   (b"\t012345\n", b"\t011345\n"),
                                   (b"P\t1\t0\t-", b"P\t1\t1\t-"),
                                   (b"A\t1\t", b"A\t2\t"),
                                   (b"P\t129\t0\t", b"P\t128\t0\t")]:
            self.assertIn(start, data)
            with self.assertRaises(ValueError):
                observe.expected(data.replace(start, replacement, 1))
        with self.assertRaises(ValueError):
            observe.expected(data[:-1])

    def test_callers_and_phase_table(self):
        self.assertEqual(m.range_paths.callers(ref, m.require), self.doc["paths"])
        self.assertEqual([p["steps"] for p in self.doc["paths"]], [32, 36])
        offsets = struct.unpack("<6i", ref.read(m.JUMP, 24))
        for n, (entry, field, addr, label) in enumerate(m.PHASES):
            self.assertEqual(label.decode(), observe.REASONS[n])
            self.assertEqual(m.JUMP+offsets[n], m.PHASE+entry)
            self.assertEqual(ref.destination(ref.body(m.PHASE), m.PHASE, field), addr)
            self.assertEqual(ref.read(addr, len(label)), label)
        self.assertEqual(m.q.GOALS[m.REQUEST].count(m.NEXT), 3)
        self.assertEqual(m.q.GOALS[m.REQUEST].count(m.PHASE), 2)
        self.assertEqual(m.q.GOALS[m.PRUNED].count(m.QUERY), 2)
        self.assertEqual(m.q.GOALS[m.PRUNED].count(m.COUNT), 2)

    def test_prune_control(self):
        row = self.doc["unequal"]
        raw = (HERE / "pruned.bin").read_bytes()
        self.assertEqual((len(raw), len(ref.body(m.PRUNED))), (1565, 1558))
        self.assertEqual(row, m.unequal_prune(raw, row["fields"], row["sites"]))
        self.assertEqual((len(row["branches"]), len(row["fields"]), len(row["sites"])), (52, 32, 11))
        self.assertEqual(len(row["registers"]), 53)
        for i in (96, 107, 124, 135, 326, 334):
            bad = bytearray(raw)
            op = ref.decode(raw)[i]
            bad[op.address+op.size-1] ^= 1
            with self.assertRaises((ValueError, KeyError)):
                m.unequal_prune(bytes(bad), row["fields"], row["sites"])
        with self.assertRaises(ValueError):
            m.unequal_prune(raw, row["fields"], row["sites"][1:])
        for i in range(len(row["fields"])):
            bad = copy.deepcopy(row["fields"])
            bad[i]["destination"] ^= 1
            with self.assertRaises(ValueError):
                m.unequal_prune(raw, bad, row["sites"])

    def test_registered_sections(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        current = HERE.parent / "RE-008-i3926-clocked-counts/expiry.json"
        active = current.relative_to(ROOT).as_posix()
        # As the two packets registered them; later packets only filled in relocation fields.
        rows = as_registered(as_registered(data["windows"], HERE.name), current.parent.name)
        windows = [w for w in rows if w.get("evidence") in (path, active)]
        self.assertEqual([w["start"] for w in windows], [*m.NEW, m.PRUNED])
        for w in windows:
            a, end = w["start"], w["end"]
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w.get("dependency"), None)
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
                self.assertEqual(historic["source_sha256"], ref.sha((HERE / "pruned.bin").read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), [m.REQUEST])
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
        self.assertEqual((cursor, fields, sites), (1564, 31, 9))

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
