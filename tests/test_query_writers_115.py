"""Whole-function, link and corruption checks for the two #115 query rows."""
import copy
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-query-writers"
C = runpy.run_path(str(HERE / "verify.py"))
ref, place = C["r"], C["place"]


class QueryWriters(unittest.TestCase):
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

    def test_only_the_two_writers_are_new(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual(len(selected), 2)
        for i, (a, size) in enumerate(((0x50E55F0, 1249), (0x50E7170, 1237))):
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
        image = C["stream"].target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), list(C["GOALS"]))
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
        self.assertEqual((len(self.rows), cursor, fields, sites), (21, 8251, 196, 37))

    def test_typed_inputs_and_shared_query(self):
        C["callers"]()
        for a, count, width, pos in ((C["REQUEST"], 293, 32, 64), (C["TIMEOUT"], 291, 20, 56)):
            code = ref.body(a)
            self.assertEqual(len(ref.decode(code)), count)
            fields = self.by_addr[a]["relocations"]
            self.assertEqual(len(fields), 25)
            fmt, = [f["offset"] for f in fields if f["destination"] == C["HEX"]]
            self.assertEqual(code[fmt-15:fmt], b"\xbe"+struct.pack("<I", width*2+2)+
                             b"\xb9"+struct.pack("<I", width)+bytes.fromhex("4531c0ff15"))
            edge, = [f["offset"] for f in fields if f["destination"] == C["QUERY"]]
            self.assertEqual(code[edge-11:edge-7], bytes([0x49, 0x83, 0xc7, pos]))
            self.assertEqual(code[0x12A:0x12E], bytes.fromhex("498d5720"))
            self.assertEqual(sum(i.mnemonic == "mov" and i.op_str.endswith("], 0xa")
                                 for i in ref.decode(code)), 1)
        q = self.by_addr[C["QUERY"]]["relocations"]
        self.assertEqual([i["destination"] for i in q[:4]],
                         [0x91997F, C["ROUND"], 0x455420, C["HASH"]])
        self.assertEqual([i["offset"] for i in (q[1], q[3])], [0x4D, 0x72])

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
