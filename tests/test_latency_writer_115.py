"""Whole-function, link and corruption checks for the clocked #115 latency row."""
import copy
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-latency-writer"
C = runpy.run_path(str(HERE / "check_link.py"))
ref, place = C["r"], C["q"].place


class LatencyWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]

    def body(self, r):
        at = r["source_offset"]
        return self.blob[at:at+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_only_the_line_is_new(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual(len(selected), 1)
        a, size = 0x50E89D0, 803
        i = 1
        w, = [w for w in data["windows"] if w["target"] == "node115" and
              w["start"] < a+size and a < w["end"]]
        self.assertIn(w, selected)
        self.assertEqual((w["start"], w["end"]), (a, a+size))
        self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))
        self.assertEqual(w["source"]["offset"], self.rows[i]["source_offset"])
        self.assertEqual(w["source"]["body_sha256"], ref.sha(self.body(self.rows[i])))
        self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
        self.assertEqual(w["relocations"], dict(path=path, pointer=["records", i, "relocations"]))
        for file in (w["source"]["path"], path):
            self.assertEqual(data["evidence_sha256"][file], ref.sha((ROOT / file).read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = C["q"].stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), list(C["q"].GOALS))
        cursor = sites = fields = 0
        for row in self.rows:
            a = row["start"]
            self.assertEqual(cursor, row["source_offset"])
            src, target = self.body(row), ref.body(a)
            self.assertEqual(row["source_body_sha256"], ref.sha(src))
            self.assertEqual(row["target_body_sha256"], ref.sha(target))
            self.assertEqual(place(src, a, row["relocations"]), target)
            self.assertEqual(row["comparison"], C["p"].compare(src, target, row["relocations"]))
            f = image.frame(a)
            self.assertEqual((row["cie"], row["cfa"], row["table"], row["personality"]),
                             (f["cie"].hex(), f["cfa"].hex(), (f["lsda"] or b"").hex(), f["personality"]))
            self.assertEqual(row["sites"], [list(s) for s in f["sites"] or []])
            cursor += len(src)
            sites += len(row["sites"])
            fields += len(row["relocations"])
        self.assertEqual(cursor, len(self.blob))
        self.assertEqual((len(self.rows), cursor, fields, sites), (21, 7544, 155, 36))

    def test_caller_and_cursor(self):
        C["calls"]()
        prior = HERE.parent / "RE-008-node115-clocked-consensus-records"
        rec = json.loads((prior / "census.json").read_bytes())["records"][0]
        self.assertEqual((rec["start"], rec["end"]), (0x4E3DFB0, 0x4E3E226))
        self.assertEqual(self.body(self.rows[0]), (prior / "bodies.bin").read_bytes()[:630])
        row = self.by_addr[C["ROW"]]
        self.assertEqual((row["source_offset"], row["end"]), (630, 0x50E8CF3))
        self.assertEqual(len(ref.decode(ref.body(C["ROW"]))), 203)
        self.assertEqual(len(row["sites"]), 6)
        self.assertEqual(len(row["relocations"]), 14)
        self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 747)
        edges = self.by_addr[C["SEQ"]]["relocations"]
        self.assertEqual([f["offset"] for f in edges if f["destination"] == C["STEP"]],
                         [0x164, 0x284, 0x3D4])
        self.assertEqual([f["offset"] for f in edges if f["destination"] == C["q"].RAW],
                         [0x1BB, 0x2FD])
        self.assertEqual([f["offset"] for f in edges if f["destination"] == C["FLOAT"]],
                         [0x1EE, 0x331])

    def test_number_and_ownership(self):
        num = self.by_addr[C["FLOAT"]]
        self.assertEqual(num["end"]-num["start"], 230)
        self.assertEqual(num["comparison"]["equal_non_relocation_bytes"], 214)
        b = ref.body(C["FLOAT"])
        self.assertEqual(struct.unpack_from("<Q", b, 0x19)[0], 0x7FFF_FFFF_FFFF_FFFF)
        self.assertEqual(struct.unpack_from("<Q", b, 0x26)[0], 0x7FF0_0000_0000_0000)
        self.assertEqual(b[0x4A:0x4E], b"null")
        self.assertEqual(ref.dyn[C["NUMBER"]], 0x5D0E4C0)
        for addr, size in ((C["MAP"], 39), (C["PAIR"], 40)):
            rec = self.by_addr[addr]
            self.assertEqual(len(self.body(rec)), size)
            self.assertEqual([f["destination"] for f in rec["relocations"]], [C["TREE"], ref.FREE])
        self.assertEqual(len(self.body(self.by_addr[C["TREE"]])), 845)
        self.assertEqual(len(self.body(self.by_addr[C["STEP"]])), 532)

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

    def test_altered_fields_and_twins(self):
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
        for a, b in ((0x5963A10, 0x14CAC50), (0x5963650, 0x14CAB60), (0x50F0580, 0x57E1970)):
            # The raw bodies are identical. The calls bind different copies.
            self.assertEqual(self.body(self.by_addr[a]), self.body(self.by_addr[b]))
            self.assertNotEqual(ref.body(a), ref.body(b))


if __name__ == "__main__":
    unittest.main()
