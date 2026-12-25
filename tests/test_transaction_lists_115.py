"""Recheck all complete list sections, references, exception tables and controls."""
import copy
import json
import subprocess
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "research/work-items/RE-008-i3926-transaction-lists"))

from list_sources import HERE, PACKETS
import verify_lists as proof


class ReportLists(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {}
        for case in PACKETS:
            m = proof.source(case)
            doc = json.loads((HERE / (case+".json")).read_bytes())
            raw = (HERE / (case+".bin")).read_bytes()
            row, = doc["records"]
            cls.rows[case] = m, doc, row, raw

    def test_rebuild_sections(self):
        for case in PACKETS:
            with self.subTest(case=case):
                subprocess.run([sys.executable, "-B", "-u", HERE / "build.py", case, "--repeat", "--controls"],
                               cwd=ROOT, check=True)

    def test_complete_sections(self):
        totals = [0]*6
        for case, (m, doc, row, raw) in self.rows.items():
            with self.subTest(case=case):
                a = proof.FOCUS[case]
                target = m.r.body(a)
                self.assertEqual(doc["sha256"], m.r.SHA)
                self.assertEqual(len(raw), len(target))
                self.assertEqual((a, a+len(raw), 0), (row["start"], row["end"], row["source_offset"]))
                self.assertEqual((m.r.sha(raw), m.r.sha(target)),
                                 (row["source_body_sha256"], row["target_body_sha256"]))
                fields = row["relocations"]
                self.assertEqual(m.q.place(raw, a, fields), target)
                stats, graph = proof.comparison(m, a, raw, fields, row["sites"])
                self.assertEqual(stats, row["comparison"])
                self.assertEqual(graph, row["flow"])
                self.assertTrue(stats["relocation_qualified"])
                self.assertFalse(stats["raw_equal"])
                self.assertFalse(stats["non_relocation_difference_offsets"])
                counts = [len(raw), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
                          len(fields), len(graph["branches"]), len(row["sites"])]
                totals = [x+y for x, y in zip(totals, counts, strict=True)]
                self.assertEqual(set(doc["helpers"]), {hex(k) for k in m.q.GOALS if k != a})
                self.assertEqual([f["offset"] for f in fields], m.q.offsets(a))
        self.assertEqual(totals, [5827, 5412, 5403, 106, 178, 24])

    def test_earlier_negatives_and_siblings(self):
        for case, (m, doc, row, raw) in self.rows.items():
            with self.subTest(case=case):
                prior = json.loads((m.HERE / "records.json").read_bytes())
                for item in prior["records"]:
                    self.assertEqual(item["source_body_sha256"], doc["helpers"][hex(item["start"])])
                if case == "keys":
                    error = prior["error_map"]
                    old = (m.HERE / "unequal.bin").read_bytes()
                    self.assertEqual(m.r.sha(old[prior["unequal"]["source_length"]:]), error["object_sha256"])
                    self.assertEqual(doc["producers"], prior["producers"])
                else:
                    self.assertEqual(doc["paths"], prior["paths"])
                earlier = prior["unequal"]
                name = {"keys": "unequal.bin", "groups": "writer.bin", "commit": "long_tuple.bin"}[case]
                section = (m.HERE / name).read_bytes()[:earlier["source_length"]]
                self.assertNotEqual(len(section), len(raw))
                digest = "object_sha256" if case == "keys" else "source_sha256"
                self.assertEqual(earlier[digest], m.r.sha(section))

    def test_all_bytes_and_extents(self):
        for case, (m, _, row, raw) in self.rows.items():
            a, fields = proof.FOCUS[case], row["relocations"]
            target = m.r.body(a)
            offsets = {f["offset"]+k for f in fields for k in range(4)}
            self.assertEqual(len(offsets), 4*len(fields))
            for bad in (raw[1:], raw[:-1], raw+b"\0"):
                with self.assertRaises(ValueError):
                    m.q.place(bad, a, fields)
            for at in range(len(raw)):
                trial = bytearray(raw)
                trial[at] ^= 1
                if at in offsets:
                    with self.assertRaises(ValueError):
                        m.q.place(trial, a, fields)
                else:
                    self.assertNotEqual(m.q.place(trial, a, fields), target, (case, at))

    def test_reference_identity_and_order(self):
        for case, (m, _, row, raw) in self.rows.items():
            a, fields = proof.FOCUS[case], row["relocations"]
            for i in range(len(fields)):
                for prop in ("offset", "width", "kind", "role", "addend", "destination"):
                    bad = [x.copy() for x in fields]
                    if prop == "role":
                        bad[i][prop] += "?"
                    else:
                        bad[i][prop] ^= 1
                    with self.assertRaises(ValueError):
                        m.q.place(raw, a, bad)
            for bad in (fields[:-1], fields[::-1], fields+[fields[-1]]):
                with self.assertRaises(ValueError):
                    m.q.place(raw, a, bad)

    def test_unwind_and_sites(self):
        for case, (m, _, row, raw) in self.rows.items():
            a = proof.FOCUS[case]
            frame = m.q.stream.target().frame(a)
            self.assertEqual(len(raw), frame["range"])
            for name in ("cfa", "cie"):
                self.assertEqual(row[name], frame[name].hex())
            self.assertEqual(row["table"], frame["lsda"].hex())
            self.assertEqual(row["personality"], frame["personality"])
            self.assertEqual(row["sites"], [list(x) for x in frame["sites"]])
            for i in range(len(row["sites"])):
                for j in range(4):
                    bad = copy.deepcopy(row["sites"])
                    bad[i][j] ^= 1
                    with self.assertRaises(ValueError):
                        proof.comparison(m, a, raw, row["relocations"], bad)


    def test_registry(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        registry = load_registry(ROOT)
        for case, (m, doc, row, raw) in self.rows.items():
            a = row["start"]
            with self.subTest(case=case):
                active, = [w for w in as_registered(registry["windows"], HERE.name) if w["target"] == "node115" and
                           a < w["end"] and w["start"] < row["end"]]
                body = (HERE / (case+".bin")).relative_to(ROOT).as_posix()
                record = (HERE / (case+".json")).relative_to(ROOT).as_posix()
                self.assertEqual((active["start"], active["end"]), (a,row["end"]))
                self.assertEqual(active["component"], "foundation")
                self.assertNotIn("dependency", active)
                self.assertNotIn("comparison_mode", active)
                self.assertEqual(active["source"], dict(path=body, encoding="binary", offset=0,
                                 length=len(raw), body_sha256=m.r.sha(raw)))
                self.assertEqual(active["target_body_sha256"], row["target_body_sha256"])
                self.assertEqual(active["evidence"], record)
                self.assertEqual(active["relocations"], dict(path=record, pointer=["records",0,"relocations"]))
                for path in (body,record):
                    self.assertEqual(registry["evidence_sha256"][path], m.r.sha((ROOT/path).read_bytes()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
