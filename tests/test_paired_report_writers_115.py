"""Whole-function, link and corruption checks for the four #115 report sites."""
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-paired-report-writers"
C = runpy.run_path(str(HERE / "verify_pairs.py"))
ref, place = C["r"], C["q"].place


class PairedReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.sources = doc["sources"]
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]

    def body(self, r):
        at = r["source_offset"]
        return self.blob[at:at+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_only_the_four_placements_are_new(self):
        from byte_progress import load_registry
        data = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        def _find_orig(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get("evidence") == path:
                    return cur
                cur = cur.get("prior_candidate")
            return None
        selected = {w["start"]: (w, orig) for w in data["windows"] if (orig := _find_orig(w)) is not None}
        self.assertEqual(len(selected), 4)
        size = 947
        for i, a in enumerate((0x25EC850, 0x25ED7F0, 0x50E3DC0, 0x50E9340)):
            w, = [w for w in data["windows"] if w["target"] == "node115" and
                  w["start"] < a+size and a < w["end"]]
            self.assertIn(a, selected)
            _, orig = selected[a]
            self.assertEqual((w["start"], w["end"]), (a, a+size))
            self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                             (w["start"], w["end"], w["target_body_sha256"]))
            self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))
            self.assertEqual(orig["source"]["offset"], self.rows[i]["source_offset"])
            self.assertEqual(orig["source"]["body_sha256"], ref.sha(self.body(self.rows[i])))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            self.assertEqual(orig["relocations"], dict(path=path, pointer=["records", i, "relocations"]))
            for file in (orig["source"]["path"], path):
                self.assertEqual(data["evidence_sha256"][file], ref.sha((ROOT / file).read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = C["q"].stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), C["ROWS"])
        cursor = sites = fields = 0
        for row in self.rows:
            a = row["start"]
            self.assertEqual(cursor % 1894, row["source_offset"])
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
        self.assertEqual(1894, len(self.blob))
        self.assertEqual((len(self.rows), cursor, fields, sites), (4, 3788, 80, 24))

    def test_incoming_calls_and_transfers(self):
        targets = [0x27860C0, 0x26A71C0, 0x4FAED00, 0x5A2FF40]
        self.assertEqual([source["value"] for source in self.sources], targets)
        for details, saved in zip(C["PATHS"], self.sources, strict=True):
            self.assertEqual(C["producer"](details), saved)
            code = ref.body(saved["row"])
            self.assertEqual(len(ref.decode(code)), 226)
            outputs = self.by_addr[saved["row"]]["relocations"]
            self.assertEqual((len(outputs), outputs[3]["offset"]), (20, 0x135))
            self.assertEqual(outputs[3]["destination"], saved["value"])
            self.assertEqual(sum(i.mnemonic == "mov" and i.op_str.endswith("], 0xa")
                                 for i in ref.decode(code)), 1)
            other_reg = "rax" if details[5] != "rax" else "ebp"
            for n, wrong in ((3, b"x"+details[3][1:]), (4, details[4]+8), (5, other_reg),
                             (6, details[6]+1), (7, details[7]+1)):
                with self.assertRaises(ValueError):
                    C["producer"](details[:n]+(wrong,)+details[n+1:])

    def test_region_and_payload_are_independent(self):
        # Each pair uses different code. Each duplicate uses a different
        # placement and primary field target, even with identical code.
        for n, row in enumerate(self.rows):
            a, fields = row["start"], row["relocations"]
            other, twin = self.rows[n ^ 1], self.rows[n ^ 2]
            self.assertEqual(self.body(row), self.body(twin))
            self.assertNotEqual(self.body(row), self.body(other))
            self.assertNotEqual(ref.body(a), ref.body(twin["start"]))
            with self.assertRaises(ValueError):
                place(self.body(row), a, twin["relocations"])
            with self.assertRaises(ValueError):
                place(self.body(row), a, other["relocations"])
            try:
                placed = place(self.body(other), a, fields)
            except ValueError:
                continue
            self.assertNotEqual(placed, ref.body(a))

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
