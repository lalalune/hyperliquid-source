"""Replay the actual child-peer decision, element fields and complete compiler bodies."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3927-child-peer-status-line"
sys.path.insert(0, str(HERE))
import check_status as m
import runtime

ref, place = m.r, m.q.place


class ChildPeerWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]

    def body(self, r):
        start = r["source_offset"]
        return self.blob[start:start+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_reference_decisions(self):
        raw, replies, stream = runtime.history()
        self.assertEqual((len(raw.splitlines()), len(stream), stream.count(b"\n")), (324, 815216, 289))
        self.assertEqual(runtime.digest(stream), "cb251855a9c4b25f7af900bc0cac027bbf25cd498876fdf765bc2ec0aa329cf4")
        cursor = 0
        changes = []
        for _ in range(324):
            flag, n = struct.unpack_from("<BI", replies, cursor)
            self.assertIn(flag, (0, 1))
            cursor += 5
            self.assertGreaterEqual(n, 2)
            self.assertEqual(replies[cursor], 1)
            cursor += n
            changes.append(flag)
        self.assertEqual(cursor, len(replies))
        self.assertEqual(cursor-5*len(changes), 126950)
        self.assertEqual(changes[:4], [1, 0, 1, 0])
        self.assertEqual((sum(changes), changes[-1]), (289, 0))

    def test_pair_and_tree_calls(self):
        m.edges()
        line = self.by_addr[m.ROW]
        seq = self.by_addr[m.SEQ]
        self.assertEqual((line["start"], line["end"]), (0x50E7C90, 0x50E8120))
        self.assertEqual((seq["start"], seq["end"]), (0x50457F0, 0x5045CEC))
        self.assertEqual(len(ref.decode(ref.body(m.ROW))), 284)
        self.assertEqual(len(ref.decode(ref.body(m.SEQ))), 309)
        self.assertEqual([f["offset"] for f in seq["relocations"] if f["destination"] == m.STEP],
                         [0x173, 0x264, 0x3A8])
        self.assertEqual([f["offset"] for f in seq["relocations"] if f["destination"] == m.base.IP],
                         [0x1A6, 0x2C1])
        self.assertEqual([f["offset"] for f in seq["relocations"] if f["destination"] == m.VALUE],
                         [0x1D9, 0x2F8])
        self.assertEqual([f["destination"] for f in line["relocations"]][3], m.SEQ)
        self.assertEqual(m.q.GOALS[m.VALUE][:4], [0x4596D8, m.FLAG, 0x451D50, m.COUNT])
        self.assertEqual(ref.read(0x4596D8, 8), b"verified")
        self.assertEqual(ref.read(0x451D50, 16), b"connection_count")
        self.assertEqual(m.q.offsets(m.SAME), [0x18A])

    def test_registry(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual(len(selected), 2)
        self.assertEqual({w["start"] for w in selected}, {m.ROW, m.SEQ})
        for w in selected:
            a = w["start"]
            only, = [v for v in data["windows"] if v["target"] == "node115" and
                     v["start"] < w["end"] and a < v["end"]]
            self.assertEqual(w, only)
            item = self.by_addr[a]
            self.assertEqual((w["component"], w.get("dependency")),
                             ("foundation", None if a == m.ROW else "vendored-crates"))
            self.assertEqual(w["source"]["offset"], item["source_offset"])
            self.assertEqual(w["source"]["body_sha256"], ref.sha(self.body(item)))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            pointer = ["records", self.rows.index(item), "relocations"]
            self.assertEqual(w["relocations"], dict(path=path, pointer=pointer))
            for file in (w["source"]["path"], path):
                self.assertEqual(data["evidence_sha256"][file], ref.sha((ROOT / file).read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), [m.ROW, m.SEQ])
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
        self.assertEqual((cursor, fields, sites), (2444, 37, 6))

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
