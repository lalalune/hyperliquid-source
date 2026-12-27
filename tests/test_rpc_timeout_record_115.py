"""Full-extent and mutation checks for the RPC timeout diagnostic."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-rpc-timeout-record"
sys.path.insert(0, str(HERE))
import fixture
import verify_timeout as m

r, p, START = m.r, m.p, m.ROW


class TimeoutWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((HERE / "records.json").read_bytes())
        cls.item, = cls.doc["records"]
        cls.raw = (HERE / "writer.bin").read_bytes()
        cls.fields = cls.item["relocations"]
        cls.target = r.body(START)

    def test_build_ordinary_and_prepared_lines(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py", "--repeat", "--controls"],
                       cwd=ROOT, check=True)

    def test_fixture(self):
        source, output = fixture.fixture()
        self.assertEqual(r.sha(source), "1ba681cbf358704af69fbc21a40d94c3559778675b6af74518a76a8d1da8ad94")
        self.assertEqual(r.sha(output), "ffcbe6aa0d494cec19fe896abfa71c301b57f14800a9bf7fa331e2810e155aac")
        lines = output.split(b"\n")
        self.assertEqual((len(output), len(lines), lines.pop()), (330800, 790, b""))
        self.assertEqual(tuple(map(len, lines[-len(fixture.SIZES):])), fixture.SIZES)
        rows = [json.loads(line) for line in lines]
        self.assertEqual(rows[0], ["2024-02-29T07:08:09.010203",
                                   ["Rpc connection timed out", "0.255.0.0:0", ""]])
        self.assertEqual(rows[1][1][1], "[::ffff:0.255.0.0]:0")
        self.assertEqual(rows[6][0], "2016-12-31T23:59:60.999999999")
        self.assertEqual(rows[772][1][1], "[" + ":".join(["ffff"]*8) + "%4294967295]:65535")
        self.assertEqual(rows[772][1][2], "".join(map(chr, range(32))))
        self.assertEqual({key for _, (key, _, _) in rows}, {"Rpc connection timed out"})

    def test_source_and_earlier_gaps(self):
        m.origins()
        clocked = HERE.parent / "RE-001-node115-clocked-writers"
        self.assertIn("put 0x50e62e0 source/target 1101 1151", (clocked / "offline.log").read_text())
        self.assertIn("outside 0x50e62e0 [1178] target 1151", (m.PREV / "offline.log").read_text())
        self.assertEqual(m.q.offsets(m.CLOCK)[5], 0x15D)
        self.assertEqual(m.q.GOALS[m.CLOCK][5], START)
        self.assertEqual(r.read(0x93B663, 24), b"Rpc connection timed out")
        self.assertEqual([x["offset"] for x in self.fields if x["destination"] == r.ESC],
                         [0x11F, 0x1BB])
        self.assertEqual([x["offset"] for x in self.fields if x["destination"] == m.SOCKET], [0x14C])
        self.assertEqual([x["offset"] for x in self.fields if x["destination"] == m.q.R2], [0x42C])
        self.assertEqual(sum(x["destination"] == r.RES for x in self.fields), 9)
        self.assertEqual(len(m.stream.socket.GOALS), 25)

    def test_extent_and_presented_bytes(self):
        x = self.item
        self.assertEqual(self.doc["sha256"], r.SHA)
        self.assertEqual((x["start"], x["end"], x["source_offset"]), (START, START+1151, 0))
        self.assertEqual(len(self.raw), 1151)
        self.assertEqual(x["source_body_sha256"], r.sha(self.raw))
        self.assertEqual(x["target_body_sha256"], r.sha(self.target))
        self.assertEqual(p.place(self.raw, START, self.fields), self.target)
        counts = p.compare(self.raw, self.target, self.fields)
        self.assertEqual(x["comparison"], counts)
        self.assertEqual((counts["raw_equal_bytes"], counts["relocation_bytes"],
                          counts["equal_non_relocation_bytes"]), (1059, 104, 1047))
        self.assertTrue(counts["relocation_qualified"])
        self.assertFalse(counts["raw_equal"])
        self.assertEqual([f["offset"] for f in self.fields], p.operand_offsets(START))
        self.assertEqual(len(self.fields), 26)

    def test_frame(self):
        frame = m.stream.target().frame(START)
        self.assertEqual(frame["range"], 1151)
        for name in ("cie", "cfa"):
            self.assertEqual(self.item[name], frame[name].hex())
        self.assertEqual(self.item["personality"], frame["personality"])
        self.assertEqual(self.item["table"], frame["lsda"].hex())
        self.assertEqual(self.item["sites"], [list(x) for x in frame["sites"]])
        self.assertEqual(len(self.item["sites"]), 6)

    def test_each_byte_and_extent(self):
        for trial in (self.raw[1:], self.raw[:-1], self.raw+b"\0"):
            with self.assertRaises(ValueError):
                p.place(trial, START, self.fields)
        slots = {f["offset"] + i for f in self.fields for i in range(4)}
        for i in range(len(self.raw)):
            trial = bytearray(self.raw)
            trial[i] ^= 1
            if i in slots:
                with self.assertRaises(ValueError):
                    p.place(trial, START, self.fields)
            else:
                self.assertNotEqual(p.place(trial, START, self.fields), self.target, i)

    def test_each_external_reference(self):
        for i in range(len(self.fields)):
            for k in ("kind", "offset", "width", "role", "addend", "destination"):
                fields = copy.deepcopy(self.fields)
                if k == "role":
                    fields[i][k] += "?"
                else:
                    fields[i][k] ^= 1
                with self.assertRaises(ValueError):
                    p.place(self.raw, START, fields)
        for fields in (self.fields[::-1], self.fields[1:], self.fields + [self.fields[-1]]):
            with self.assertRaises(ValueError):
                p.place(self.raw, START, fields)

    def test_registry(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        reg = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        reg["windows"] = as_registered(reg["windows"], HERE.name)
        evidence = (HERE / "records.json").relative_to(ROOT).as_posix()
        source = (HERE / "writer.bin").relative_to(ROOT).as_posix()
        row, = [w for w in reg["windows"] if w["target"] == "node115" and
                w["start"] < self.item["end"] and START < w["end"]]
        self.assertEqual((row["start"], row["end"], row["component"], row.get("dependency")),
                         (START, START+1151, "foundation", None))
        self.assertEqual(row["target_body_sha256"], r.sha(self.target))
        self.assertEqual(row["source"], dict(path=source, encoding="binary", offset=0,
                                             length=len(self.raw), body_sha256=r.sha(self.raw)))
        self.assertEqual(row["evidence"], evidence)
        self.assertEqual(row["relocations"], dict(path=evidence, pointer=["records", 0, "relocations"]))
        for name in (evidence, source):
            self.assertEqual(reg["evidence_sha256"][name], r.sha((ROOT / name).read_bytes()))


if __name__ == "__main__":
    unittest.main()
