"""Issue #3909. Exercise the process fallback chain and integrated CGU records."""
import json
from pathlib import Path
import runpy
import unittest

HERE = (Path(__file__).resolve().parents[1] /
        "research/work-items/RE-015-node115-constants-lazy-selectors/initializer")
V = runpy.run_path(str(HERE / "verify.py"))


class ProcessInitializer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "records.json").read_bytes())
        cls.image = V["PARENT"]["ELF"].read_bytes()
        cls.frames, sec, cls.links = V["PARENT"]["index"](cls.image)
        cls.delta = sec[".text"]["offset"] - sec[".text"]["address"]

    def test_both_missing_field_calls_follow_process_home(self):
        self.assertEqual(self.report["sha256"], V["PARENT"]["SHA"])
        self.assertEqual(tuple(map(tuple, self.report["calls"])), V["CALLS"])
        for va, slot, dest in V["CALLS"]:
            data = self.image[va+self.delta:va+self.delta+6]
            self.assertIn(dest, self.frames)
            V["check_call"](data, va, slot, dest, self.links)
            for i in range(len(data)):
                changed = bytearray(data)
                changed[i] ^= 1
                with self.assertRaises(ValueError):
                    V["check_call"](changed, va, slot, dest, self.links)
            with self.assertRaises(ValueError):
                V["check_call"](data, va, slot, dest, {slot: dest+8})

    def test_compiler_bodies_and_relocation_controls(self):
        source = (HERE / "source.bin").read_bytes()
        self.assertEqual(len(source), 1242)
        reference = V["references"]()
        self.assertEqual([r["start"] for r in self.report["records"]], list(V["NAMES"]))
        self.assertEqual([r["start"] for r in self.report["gaps"]], list(V["OPEN"]))
        offset = 0
        for row in self.report["records"]:
            start, fields = row["start"], row["fields"]
            end = self.frames[start]["end"]
            self.assertEqual(row["offset"], offset)
            self.assertEqual(row["size"], end-start)
            raw = source[offset:offset+row["size"]]
            offset += len(raw)
            captured = self.image[start+self.delta:end+self.delta]
            self.assertEqual(V["digest"](captured), row["target_sha256"])
            self.assertEqual(V["digest"](raw), row["source_sha256"])
            ref = reference[start]
            V["replay"](ref, raw, fields, captured)
            with self.assertRaises(ValueError):
                V["replay"](ref, raw[:-1], fields, captured)
            with self.assertRaises(ValueError):
                V["replay"](ref, raw, fields, bytes([captured[0] ^ 1])+captured[1:])
            for i, (off, kind, add) in enumerate(fields):
                bad = fields.copy()
                bad[i] = [off, kind, add+1]
                with self.assertRaises(ValueError):
                    V["replay"](ref, raw, bad, captured)
                plan = ref["placed_fields"].copy()
                plan[i] = dict(plan[i], destination=plan[i]["destination"]+8)
                with self.assertRaises(ValueError):
                    V["replay"](dict(ref, placed_fields=plan), raw, fields, captured)
        self.assertEqual(offset, len(source))
