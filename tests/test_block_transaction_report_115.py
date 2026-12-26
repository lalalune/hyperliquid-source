"""Replay received block identifiers and check complete #115 writer bodies."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-block-transaction-report"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
sys.path.insert(0, str(HERE))
import verify_groups as m
import observe

ref, place = m.r, m.q.place


class ReceivedBlockReport(unittest.TestCase):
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
        observations = (HERE / "observed.tsv").read_bytes()
        self.assertEqual(ref.sha(observations), "44c3bd8663fd69a08f1337c8d66170cd693a01133ddc2713769ef595d2671148")
        raw = observe.expected(observations)
        self.assertEqual(ref.sha(raw), "8dda81c62061b2fbf04283fe5a83a9cdac33f3ad337a1e0ee19cf6031820f554")
        rows = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(len(rows), 53)
        for stamp, (label, _) in rows:
            self.assertEqual(stamp, observe.TIME)
            self.assertEqual(label, "handle_blocks_and_txs")
        inputs = [r[1][1][0] for r in rows[:47]]
        self.assertEqual(inputs[0], inputs[1])
        self.assertEqual(inputs[0], ["0x"+observe.fixture_key("b1"), []])
        self.assertEqual([len(r[1][1]) for r in rows[47:]], [18, 9, 9, 7, 4, 47])
        self.assertEqual(rows[-1][1][1], inputs)
        self.assertEqual([pair for r in rows[47:-1] for pair in r[1][1]], inputs)
        h, i = [r[1][1] for r in rows[-3:-1]]
        self.assertEqual(h[0][1], ["0x"+observe.fixture_key(k) for k in ("t1", "t3")])
        self.assertEqual(h[1][1], ["0x"+observe.fixture_key(k) for k in ("t2", "u1")])
        self.assertEqual(h[0][0], i[0][0])
        self.assertNotEqual(h[0][1], i[0][1])
        self.assertTrue(i[0][1][0].startswith("0xd4ab5ebb8acb"))

    def test_invalid_observations(self):
        data = (HERE / "observed.tsv").read_bytes()
        rows = data.splitlines(keepends=True)
        with self.assertRaises(ValueError):
            observe.expected(b"".join(rows[1:]))
        with self.assertRaises(ValueError):
            observe.expected(b"".join(reversed(rows)))
        for row in rows:
            fields = row.split(b"\t")
            bad = fields[:]
            bad[1] = bytes([fields[1][0] ^ 1])+fields[1][1:]
            with self.assertRaises(ValueError):
                observe.expected(data.replace(row, b"\t".join(bad)))
            if b"," in fields[2]:
                keys = fields[2].strip().split(b",")
                bad_row = b"\t".join(fields[:2]+[b",".join(reversed(keys))])+b"\n"
                with self.assertRaises(ValueError):
                    observe.expected(data.replace(row, bad_row))

    def test_call_and_pointer_constants(self):
        self.assertEqual(m.block_paths.callers(ref, m.require), self.doc["paths"])
        self.assertEqual(self.doc["paths"][0]["steps"], 45)
        values = [(40, 40), (80, 80), (4, 4), (0, 1)]
        for a, expected in zip(m.VECTORS, values, strict=True):
            self.assertEqual(struct.unpack("<QQ", ref.read(a, 16)), expected)
        # Four references per vector iteration. The scalar remainder and
        # every empty list keep the original order, including duplicates.
        for n in range(128):
            offsets = []
            for i in range(0, n//4*4, 4):
                low = [(i+j)*40 for j in (0, 1)]
                offsets.extend(low+[x+80 for x in low])
            offsets.extend(i*40 for i in range(n//4*4, n))
            self.assertEqual(offsets, list(range(0, n*40, 40)))

    def test_writer_control(self):
        row = self.doc["unequal"]
        raw = (HERE / "writer.bin").read_bytes()
        self.assertEqual((len(raw), len(ref.body(m.WRITER))), (2363, 2353))
        self.assertEqual(row, m.unequal_writer(raw, row["fields"], row["sites"]))
        self.assertEqual((len(row["branches"]), len(row["fields"]), len(row["sites"])), (71, 40, 9))
        self.assertEqual(len(row["registers"]), 64)
        self.assertEqual([edge for edge in row["branches"] if edge[0] in (88, 96, 222)],
                         [[88, 367, 364], [96, 105, 104], [222, 94, 94]])
        for i in (88, 95, 96, 104, 220, 221, 364, 365):
            trial = bytearray(raw)
            op = ref.decode(raw)[i]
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
        updated = "research/work-items/RE-008-i3926-transaction-lists/groups.json"
        # The additional writer lives in the transaction-list packet's own placement history.
        original = as_registered(data["windows"], HERE.name)
        writers = as_registered(original, "RE-008-i3926-transaction-lists")
        windows = [w for w in writers if w.get("evidence") in (path, updated)]
        self.assertEqual([w["start"] for w in windows], [*m.NEW, m.WRITER])
        for w in windows:
            a, end = w["start"], w["end"]
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w.get("dependency"), "rust-alloc" if a == m.GATHER else None)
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
                self.assertEqual(a, m.WRITER)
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
        self.assertEqual((cursor, fields, sites), (522, 10, 2))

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
