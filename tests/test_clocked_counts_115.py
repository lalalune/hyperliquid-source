"""Verify the full 5,102-byte size report and distinguish both earlier approximations."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-clocked-counts"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
sys.path.insert(0, str(HERE))
import branches as flow
import verify_counts as m
import verify_pruned as expiry

r, q, START = m.r, m.q, m.WRITER


class WriterChecks:
    """Shared operand, byte, unwind and registry checks for each complete FDE."""

    @classmethod
    def setUpClass(cls):
        cls.document = json.loads((HERE / cls.evidence).read_bytes())
        cls.matched, = cls.document["records"]
        cls.writer = (HERE / cls.filename).read_bytes()
        cls.fields = cls.matched["relocations"]
        cls.target = cls.module.r.body(cls.start)
        cls.sites = cls.matched["sites"]

    def check_frame(self):
        frame = self.module.q.stream.target().frame(self.start)
        self.assertEqual(frame["range"], self.length)
        self.assertEqual(self.sites, [list(x) for x in frame["sites"]])
        self.assertEqual(self.matched["table"], frame["lsda"].hex())
        self.assertEqual(self.matched["personality"], frame["personality"])
        for key in ("cfa", "cie"):
            self.assertEqual(self.matched[key], frame[key].hex())

    def check_references(self, count):
        self.assertEqual(len(self.fields), count)
        self.assertEqual([v["offset"] for v in self.fields], self.module.q.offsets(self.start))
        for i in range(len(self.fields)):
            for prop in ("kind", "addend", "offset", "width", "role", "destination"):
                bad = [v.copy() for v in self.fields]
                if prop == "role":
                    bad[i][prop] += "?"
                else:
                    bad[i][prop] ^= 1
                with self.assertRaises(ValueError):
                    self.module.q.place(self.writer, self.start, bad)
        for fields in (self.fields[:-1], self.fields[::-1], self.fields+[self.fields[-1]]):
            with self.assertRaises(ValueError):
                self.module.q.place(self.writer, self.start, fields)

    def check_bytes(self):
        for data in (self.writer[1:], self.writer[:-1], self.writer+b"\0"):
            with self.assertRaises(ValueError):
                self.module.q.place(data, self.start, self.fields)
        offsets = {x["offset"]+j for x in self.fields for j in range(4)}
        for at in range(len(self.writer)):
            value = bytearray(self.writer)
            value[at] ^= 1
            if at in offsets:
                with self.assertRaises(ValueError):
                    self.module.q.place(value, self.start, self.fields)
            else:
                self.assertNotEqual(self.module.q.place(value, self.start, self.fields), self.target, at)

    def check_registered(self):
        from byte_progress import load_registry
        data = load_registry(ROOT)
        (row,) = [w for w in as_registered(data["windows"], HERE.name) if w["target"] == "node115" and
                  w["start"] < self.start+self.length and self.start < w["end"]]
        source = (HERE / self.filename).relative_to(ROOT).as_posix()
        evidence = (HERE / self.evidence).relative_to(ROOT).as_posix()
        self.assertEqual((row["start"], row["end"], row["component"]), (self.start, self.start+self.length, "foundation"))
        self.assertNotIn("comparison_mode", row)
        self.assertEqual(row["source"], dict(path=source, encoding="binary", offset=0, length=self.length,
                                             body_sha256=r.sha(self.writer)))
        self.assertEqual(row["target_body_sha256"], r.sha(self.target))
        self.assertEqual(row["evidence"], evidence)
        self.assertEqual(row["relocations"], dict(path=evidence, pointer=["records", 0, "relocations"]))
        for name in (source, evidence, (self.module.BASE / self.filename).relative_to(ROOT).as_posix()):
            self.assertEqual(data["evidence_sha256"][name], r.sha((ROOT / name).read_bytes()))


class CounterProjection(WriterChecks, unittest.TestCase):
    module, start, length = m, START, 5102
    filename, evidence = "writer.bin", "records.json"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.row = {**cls.matched, **cls.document["control"]}
        cls.raw = (HERE / "reload.bin").read_bytes()
        cls.placed = q.place(cls.raw, START, cls.fields)

    def test_build(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py", "--repeat", "--controls"],
                       cwd=ROOT, check=True)

    def test_complete_writer(self):
        row = self.matched
        self.assertEqual((row["start"], row["end"], row["source_offset"]), (START, START+5102, 0))
        self.assertEqual((row["source_body_sha256"], row["target_body_sha256"]),
                         (r.sha(self.writer), r.sha(self.target)))
        self.assertEqual(q.place(self.writer, START, self.fields), self.target)
        counts, proof = m.comparison(self.writer, self.fields, self.sites, cached=True)
        self.assertEqual(counts, row["comparison"])
        self.assertEqual(proof, row["flow"])
        self.assertEqual((counts["raw_equal_bytes"], counts["relocation_bytes"],
                          counts["non_relocation_bytes"], counts["equal_non_relocation_bytes"]),
                         (4716, 400, 4702, 4702))
        self.assertTrue(counts["relocation_qualified"])
        self.assertFalse(counts["raw_equal"])
        self.assertFalse(counts["non_relocation_difference_offsets"])
        self.assertEqual((proof["instructions"], len(proof["branches"])), (1202, 157))
        self.assertEqual(proof["branches"], self.row["flow"]["branches"])
        self.assertIn([0x79D, 0x8CF], proof["branches"])
        self.assertEqual(proof["overwrites"], self.row["flow"]["overwrites"])
        self.assertEqual([i for i, (a, b) in enumerate(zip(self.writer, self.raw, strict=True)) if a != b],
                         self.row["comparison"]["non_relocation_difference_offsets"])

    def test_reject_exchanged_objects(self):
        with self.assertRaises(ValueError):
            m.comparison(self.raw, self.fields, self.sites, cached=True)
        with self.assertRaises(ValueError):
            m.comparison(self.writer, self.fields, self.sites)
        for i in self.row["comparison"]["non_relocation_difference_offsets"]:
            bad = bytearray(self.writer)
            bad[i] = self.raw[i]
            with self.assertRaises(ValueError):
                m.comparison(bytes(bad), self.fields, self.sites, cached=True)

    def test_prior_measurement(self):
        old = (m.BASE / "writer.bin").read_bytes()
        previous = json.loads((m.BASE / "records.json").read_bytes())["unequal"]
        self.assertEqual((len(old), len(self.raw), len(self.target)), (5204, 5102, 5102))
        self.assertEqual(r.sha(old), previous["source_sha256"])
        self.assertEqual(previous["target_sha256"], self.row["target_body_sha256"])
        self.assertEqual(m.prev.unequal_writer(old, previous["fields"], previous["sites"]), previous)
        self.assertEqual(set(self.document["helpers"]), {hex(a) for a in q.GOALS if a != START})

    def test_unmasked_mismatch(self):
        row = self.row
        self.assertEqual(self.document["sha256"], r.SHA)
        self.assertEqual((row["start"], row["end"], row["source_offset"]), (START, START+5102, 0))
        self.assertEqual(row["source_body_sha256"], r.sha(self.raw))
        self.assertEqual(row["target_body_sha256"], r.sha(self.target))
        counts, proof = m.comparison(self.raw, self.fields, self.sites)
        self.assertEqual(counts, row["comparison"])
        self.assertEqual(proof, row["flow"])
        self.assertEqual((counts["raw_equal_bytes"], counts["relocation_bytes"],
                          counts["non_relocation_bytes"], counts["equal_non_relocation_bytes"]),
                         (4701, 400, 4702, 4687))
        self.assertFalse(counts["raw_equal"])
        self.assertFalse(counts["relocation_qualified"])
        self.assertEqual(counts["non_relocation_difference_offsets"],
                         [0x79F, 0x8C7, 0x8C9, 0x8CB, 0x8CD, 0x8CF, 0x8D1, 0x8D8, 0x8DA,
                          0x8E3, 0x8E5, 0x12FC, 0x12FE, 0x1304, 0x1306])
        self.assertEqual(proof["redirected"], [0x79D, 0x8CF, 0x8C7])
        self.assertEqual((proof["instructions"], len(proof["branches"]), len(proof["changed"])),
                         (1202, 157, 8))

    def test_join_liveness(self):
        killed = self.row["flow"]["overwrites"]
        self.assertEqual(killed["0x8e7"]["rbx"], dict(replaced=[0x8E7], unwind=[]))
        self.assertEqual(killed["0x8e7"]["r15"], dict(replaced=[0x93D, 0x9C5], unwind=[]))
        self.assertEqual(killed["0x13cc"]["rbx"], dict(replaced=[0x13CC], unwind=[]))
        self.assertEqual(killed["0x13cc"]["r15"], dict(replaced=[], unwind=[0x13E9]))
        for code in (self.placed, self.target):
            nodes = flow.decoded(code)
            edges, incoming, _ = flow.edges(nodes)
            self.assertEqual(incoming[0x8D8], {0x8D2, 0x1308})
            self.assertEqual(edges[0x8D2], {0x8D8, 0x12EC})
            self.assertNotIn(0x79D, flow.reach(edges, 0, 0xEC))
            self.assertNotIn(0x79D, flow.reach(edges, 0, 0x796))

    def test_all_numeric_reloads(self):
        original = set(m.prev.SKIP)
        self.assertEqual(len(original), 6)
        for raw in (self.target, self.placed):
            ops = r.decode(raw)
            self.assertEqual([ops[i].address for i in sorted(original)],
                             [0x249, 0x340, 0x437, 0x52E, 0x628, 0x728])
            for i in original:
                self.assertEqual([(x.mnemonic, x.op_str) for x in ops[i-1:i+2]],
                                 [("mov", "qword ptr [r15 + 0x10], rbx"),
                                  ("mov", "rsi, qword ptr [r15 + 0x10]"),
                                  ("cmp", "qword ptr [r15], rsi")])
        self.assertEqual([x["destination"] for x in self.fields].count(m.prev.COUNT), 6)
        self.assertEqual([x["destination"] for x in self.fields].count(m.prev.COPY), 6)

    def test_all_references(self):
        self.check_references(100)

    def test_byte_and_extent_changes(self):
        self.check_bytes()
        for at in self.row["comparison"]["non_relocation_difference_offsets"]:
            value = bytearray(self.raw)
            value[at] = self.target[at]
            with self.assertRaises(ValueError):
                m.comparison(bytes(value), self.fields, self.sites)

    def test_corrupted_common_path(self):
        # Change the *same* instruction on both sides. A difference-only
        # check would miss the broken assumption about length or liveness.
        for at in (0xEC, 0x796, 0x79A, 0x8DC, 0x8E7, 0x12FC, 0x13CC):
            left, right = bytearray(self.target), bytearray(self.placed)
            left[at+2] ^= 8
            right[at+2] ^= 8
            with self.assertRaises(ValueError):
                flow.analyze(bytes(left), bytes(right), self.sites)

    def test_frame_and_cleanup(self):
        self.check_frame()
        self.assertEqual(len(self.sites), 20)
        for n in range(len(self.sites)):
            bad = copy.deepcopy(self.sites)
            bad[n][2] ^= 1
            with self.assertRaises(ValueError):
                m.comparison(self.raw, self.fields, bad)
            with self.assertRaises(ValueError):
                m.comparison(self.writer, self.fields, bad, cached=True)

    def test_one_active_entry_and_preserved_control(self):
        self.check_registered()


class ExpiredRequests(WriterChecks, unittest.TestCase):
    module, start, length = expiry, expiry.PRUNED, 1558
    filename, evidence = "pruned.bin", "expiry.json"

    def test_build_expiry(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "expiry.py", "--repeat", "--controls"],
                       cwd=ROOT, check=True)

    def test_full_sweep(self):
        row = self.matched
        start = expiry.PRUNED
        self.assertEqual((row["start"], row["end"], row["source_offset"]), (start, start+1558, 0))
        self.assertEqual(self.document["sha256"], r.SHA)
        self.assertEqual(row["source_body_sha256"], r.sha(self.writer))
        self.assertEqual(row["target_body_sha256"], r.sha(self.target))
        self.assertEqual(expiry.q.place(self.writer, start, self.fields), self.target)
        counts, proof = expiry.comparison(self.writer, self.fields, self.sites)
        self.assertEqual(counts, row["comparison"])
        self.assertEqual(proof, row["flow"])
        self.assertTrue(counts["relocation_qualified"])
        self.assertFalse(counts["raw_equal"])
        self.assertEqual((counts["raw_equal_bytes"], counts["equal_non_relocation_bytes"],
                          counts["relocation_bytes"]), (1443, 1430, 128))
        self.assertEqual((proof["instructions"], len(proof["branches"])), (379, 52))
        self.assertIn([0x257, 0x31B], proof["branches"])
        self.assertIn([0x297, 0x317], proof["branches"])
        self.assertEqual([x["destination"] for x in self.fields].count(expiry.request.QUERY), 2)
        self.assertEqual([x["destination"] for x in self.fields].count(expiry.request.COUNT), 2)
        self.assertEqual([x["destination"] for x in self.fields].count(expiry.request.COPY), 2)

    def test_earlier_bytes_and_sibling(self):
        old = (expiry.BASE / "pruned.bin").read_bytes()
        former = json.loads((expiry.BASE / "records.json").read_bytes())
        row = former["unequal"]
        self.assertEqual((len(old), len(self.writer)), (1565, 1558))
        self.assertEqual(row, expiry.request.unequal_prune(old, row["fields"], row["sites"]))
        self.assertEqual(self.document["paths"], former["paths"])
        self.assertEqual(set(self.document["helpers"]), {hex(a) for a in expiry.q.GOALS if a != expiry.PRUNED})
        self.assertEqual(self.document["helpers"][hex(expiry.request.REQUEST)],
                         r.sha((expiry.BASE / "bodies.bin").read_bytes()))

    def test_unwind_and_operands(self):
        self.check_references(32)
        self.check_frame()
        self.assertEqual(len(self.sites), 11)
        for i in range(len(self.sites)):
            bad = copy.deepcopy(self.sites)
            bad[i][2] ^= 1
            with self.assertRaises(ValueError):
                expiry.comparison(self.writer, self.fields, bad)

    def test_every_byte_and_extent(self):
        self.check_bytes()

    def test_single_registered_sweep(self):
        self.check_registered()


if __name__ == "__main__":
    unittest.main()
