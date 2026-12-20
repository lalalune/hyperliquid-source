"""Check the account-report caller chain, projections and the uncounted writer."""
import copy
import itertools
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-007-i3916-account-state-reports"
sys.path.insert(0, str(HERE))
import fixture
import origins as o
import paths
import verify_report as v

r, q = o.r, o.q


class AccountReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((HERE / "records.json").read_bytes())
        cls.tag, = cls.doc["records"]
        cls.raw = (HERE / "field.bin").read_bytes()
        cls.fields = cls.tag["relocations"]
        cls.writer = (HERE / "writer.bin").read_bytes()
        cls.other = cls.doc["unequal"]
        cls.cases = fixture.fixture()

    def test_build(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py", "--repeat", "--controls"],
                       cwd=ROOT, check=True)

    def test_target_and_links(self):
        o.origins()
        self.assertEqual(self.doc["sha256"], r.SHA)
        self.assertEqual(len(o.SITES), 4)
        self.assertEqual(q.offsets(o.CLOCK)[4], 0x13D)
        self.assertEqual(o.FIELDS[o.CLOCK][4], o.WRITER)
        self.assertEqual(o.FIELDS[o.ASSET][1:3], [o.DESCRIPTOR, o.TAG])
        self.assertEqual(q.offsets(o.ASSET)[1:3], [0x41, 0x50])
        self.assertEqual(set(self.doc["verified"]), {hex(a) for a in v.EXACT})
        self.assertEqual((len(v.EXACT), sum(len(r.body(a)) for a in v.EXACT)), (33, 13437))
        self.assertNotIn(hex(o.WRITER), self.doc["verified"])
        self.assertEqual(self.doc["verified"][hex(o.TAG)], r.sha(self.raw))

    def test_descriptor_and_corruptions(self):
        raw = r.read(o.DESCRIPTOR, 40)
        o.tag_layout(raw, o.LABELS)
        for i in range(36):  # Only the last four bytes can be padding.
            bad = bytearray(raw)
            bad[i] ^= 1
            with self.assertRaises(ValueError):
                o.tag_layout(bad, o.LABELS)
        for wrong in ((b"FAssetPosition", b"oneway"), (b"FAssetPositions", b"oneWay"),
                      o.LABELS[::-1], o.LABELS[:1]):
            with self.assertRaises(ValueError):
                o.tag_layout(raw, wrong)
        for i in (0, 1):
            bad = list(o.POINTERS)
            bad[i] += 1
            with self.assertRaises(ValueError):
                o.target_tag(bad)

    def test_whole_tag_body(self):
        t, a = self.tag, o.TAG
        self.assertEqual((t["start"], t["end"], t["source_offset"]), (a, a+547, 0))
        self.assertEqual(t["source_body_sha256"], r.sha(self.raw))
        self.assertEqual(t["target_body_sha256"], r.sha(r.body(a)))
        self.assertEqual(v.place(self.raw, a, self.fields), r.body(a))
        self.assertEqual(t["comparison"], o.p.compare(self.raw, r.body(a), self.fields))
        self.assertEqual(t["comparison"]["raw_equal_bytes"], 513)
        self.assertEqual(t["comparison"]["equal_non_relocation_bytes"], 503)
        self.assertFalse(t["comparison"]["raw_equal"])
        self.assertTrue(t["comparison"]["relocation_qualified"])
        self.assertEqual([x["offset"] for x in self.fields],
                         [0x67, 0xD1, 0x105, 0x10C, 0x117, 0x138, 0x15F, 0x189, 0x1B9, 0x1E0, 0x20D])
        frame = q.stream.target().frame(a)
        self.assertEqual((frame["range"], frame["sites"] or []), (547, []))
        self.assertEqual(t["sites"], [])
        self.assertEqual(t["table"], (frame["lsda"] or b"").hex())
        self.assertEqual(t["personality"], frame["personality"])
        for name in ("cie", "cfa"):
            self.assertEqual(t[name], frame[name].hex())

    def test_every_tag_byte(self):
        for raw in (self.raw[1:], self.raw[:-1], self.raw+b"\0"):
            with self.assertRaises(ValueError):
                v.place(raw, o.TAG, self.fields)
        external = {f["offset"]+j for f in self.fields for j in range(4)}
        for i in range(len(self.raw)):
            bad = bytearray(self.raw)
            bad[i] ^= 1
            if i in external:
                with self.assertRaises(ValueError):
                    v.place(bad, o.TAG, self.fields)
            else:
                self.assertNotEqual(v.place(bad, o.TAG, self.fields), r.body(o.TAG), i)

    def test_tag_reference_properties(self):
        for i in range(len(self.fields)):
            for key in ("offset", "width", "kind", "role", "destination", "addend"):
                fields = copy.deepcopy(self.fields)
                if key == "role":
                    fields[i][key] += "?"
                else:
                    fields[i][key] ^= 1
                with self.assertRaises(ValueError):
                    v.place(self.raw, o.TAG, fields)
        for fields in (self.fields[1:], self.fields[::-1], self.fields+[self.fields[-1]]):
            with self.assertRaises(ValueError):
                v.place(self.raw, o.TAG, fields)

    def test_outer_writer(self):
        other = self.other
        self.assertEqual((other["source_length"], other["target_length"]), (3606, 3500))
        with self.assertRaises(ValueError):
            v.place(self.writer, o.WRITER, other["fields"])
        report = paths.compare(self.writer, other["fields"], other["application"])
        self.assertEqual(json.loads(json.dumps(report)), other)
        for key, n, jumps, opens in (("application", 799, 103, 2), ("node", 789, 105, 4)):
            x = other[key]
            self.assertEqual((x["instructions"], len(x["branches"]), x["paths"]), (n, jumps, 31))
            self.assertEqual(len(x["sites"]), 9)
            self.assertEqual(dict(x["tokens"])["{"], opens)
        self.assertEqual((len(other["fields"]), len(o.FIELDS[o.WRITER])), (58, 61))
        self.assertEqual([x["destination"] for x in other["fields"]], v.LOCAL_WRITER)

    def test_outer_corruptions(self):
        fields = self.other["fields"]
        app = self.other["application"]
        for i in range(len(fields)):
            bad = copy.deepcopy(fields)
            bad[i]["destination"] ^= 1
            with self.assertRaises(ValueError):
                paths.compare(self.writer, bad, app)
        for index in (0, 2, 5):
            bad = copy.deepcopy(app)
            bad["sites"][index][0] = len(self.writer) + 1
            with self.assertRaises(ValueError):
                paths.compare(self.writer, fields, bad)
        stores = [x for x in r.decode(self.writer)
                  if x.mnemonic == "mov" and x.op_str.startswith("byte ptr [")]
        self.assertEqual(len(stores), 33)
        for op in stores:
            changed = bytearray(self.writer)
            changed[op.address + op.size - 1] = ord("!")
            with self.assertRaises(ValueError):
                paths.compare(bytes(changed), fields, app)

    def test_fixture_identity_and_time(self):
        checks = {
            "states": (256, 244914, "0f9980964ece21f1fe2b7251bab5b5d8ba659816431bccbca0773ca30bf255df"),
            "diffs": (259, 530780, "4a57a0081a8530d6fa7ae696df48534c447540515677f5e72a9f4f34cfbf13db"),
            "snapshots": (57, 4649982, "061cacc54cefe6682374f7ddfc6f7adb0c40db537e65b38527e797f651282b69"),
            "patterns": (31, 143176, "2017bc15ec4e3561a34fb0713ed4deecc54d39d61a6aa0a1151b4961d7b3cd94"),
        }
        self.assertEqual(set(self.cases), set(checks))
        for name, text in self.cases.items():
            self.assertEqual((text.count(b"\n"), len(text), r.sha(text)), checks[name])
        states = [json.loads(x) for x in self.cases["states"].split(b"\n")[:-1]]
        self.assertEqual([x["time"] for x in states], [i*0x0101010101010101 for i in range(256)])
        self.assertEqual(states[-1]["time"], 2**64-1)
        self.assertEqual(states[0]["marginSummary"]["accountValue"], "0.0")
        self.assertEqual(states[0]["marginSummary"]["totalNtlPos"], "0.0")
        self.assertEqual(states[0]["assetPositions"], [])
        self.assertEqual(states[1]["assetPositions"][0]["type"], "oneWay")
        self.assertEqual(states[1]["assetPositions"][0]["position"]["leverage"]["type"], "isolated")

    def test_map_and_diff_order(self):
        lines = [json.loads(x) for x in self.cases["snapshots"].split(b"\n")[:-1]]
        for i, size in enumerate(fixture.SIZES):
            plain, middle, repeated = [v[1] for v in lines[i*3:i*3+3]]
            pairs = plain[0]["Snapshot"]
            self.assertEqual(len(pairs), size)
            self.assertEqual([int(k[2:4], 16) for k, _ in pairs], list(range(size)))
            self.assertTrue(all(k.startswith("0x") and len(k) == 42 and k.lower() == k for k, _ in pairs))
            self.assertEqual(plain[0], middle[1])
            self.assertEqual((repeated[0], repeated[2]), (plain[0], plain[0]))
        diffs = [json.loads(x)[1] for x in self.cases["diffs"].split(b"\n")[:-1]]
        self.assertEqual(diffs[0], [])
        self.assertEqual(diffs[-1], [v[0] for v in diffs[1:257]])
        self.assertEqual(diffs[-2], [diffs[i][0] for i in (256, 2, 2, 1)])
        patterns = [tuple(next(iter(v)) for v in json.loads(row)[1])
                    for row in self.cases["patterns"].split(b"\n")[:-1]]
        self.assertEqual(patterns, [x for n in range(5) for x in itertools.product(("Snapshot", "Diff"), repeat=n)])

    def test_registry(self):
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        rows = [w for w in reg["windows"] if w.get("evidence") == path]
        self.assertEqual(len(rows), 2)
        for row in rows:
            start, end = row["start"], row["end"]
            one, = [w for w in reg["windows"] if w["target"] == "node115" and
                    start < w["end"] and w["start"] < end]
            self.assertEqual(row, one)
            self.assertEqual(end-start, len(r.body(start)))
            self.assertEqual(row["target_body_sha256"], r.sha(r.body(start)))
            self.assertEqual(row["component"], "foundation")
            if start == o.TAG:
                self.assertEqual(row["dependency"], "vendored-crates")
                self.assertEqual(row["relocations"], dict(path=path, pointer=["records", 0, "relocations"]))
                name = "field.bin"
            else:
                self.assertEqual(start, o.WRITER)
                self.assertEqual(row["comparison_mode"], "extent-mismatch")
                self.assertNotIn("relocations", row)
                self.assertNotIn("dependency", row)
                name = "writer.bin"
            file = (HERE / name).relative_to(ROOT).as_posix()
            data = (ROOT / file).read_bytes()
            self.assertEqual(row["source"], dict(path=file, encoding="binary", offset=0,
                                                 length=len(data), body_sha256=r.sha(data)))
            self.assertEqual(reg["evidence_sha256"][file], r.sha(data))
        self.assertEqual(reg["evidence_sha256"][path], r.sha((ROOT / path).read_bytes()))


if __name__ == "__main__":
    unittest.main()
