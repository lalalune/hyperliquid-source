"""Structural controls for the two #115 apply_block compilations."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-apply-block-pair-115"
spec = importlib.util.spec_from_file_location("apply_block_pair", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class ApplyBlockPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.compiled = v.load()
        cls.doc = v.report(cls.target, cls.compiled)

    def test_recompute(self):
        self.assertEqual(self.doc, json.loads((PACKET / "records.json").read_bytes()))
        for key, size, n, count in (("compact", 6432, 21, 44), ("expanded", 6500, 25, 56)):
            rec = self.doc["layouts"][key]
            self.assertEqual(rec["compiler"]["size"], size)
            for side in ("target", "compiler"):
                row = rec[side]
                self.assertEqual(len(row["calls"]), n)
                self.assertEqual(sum(map(len, row["edges"].values())), count)
                self.assertEqual(row["edges"]["save_bad"], [])
                self.assertEqual(row["edges"]["zip_results"], ["after_actions", "insert"])
                self.assertIn("save_bad", row["edges"]["binary_search"])
                self.assertEqual(row["edges"]["split_digest"], ["post"])

    def test_nonoverlapping_results(self):
        for row in self.doc["layouts"].values():
            for side in ("target", "compiler"):
                stores = row[side]["stores"]
                self.assertEqual(len(stores), 18)
                self.assertEqual(stores[-1][1:], [248, 1])
                self.assertEqual(sorted(i for _, a, n in stores for i in range(a, a + n)), list(range(249)))

    def test_wrong_layout(self):
        for key, (body, fields, pad) in self.compiled.items():
            other = "expanded" if key == "compact" else "compact"
            with self.assertRaisesRegex(ValueError, "call roles"):
                v.project(body, other, pad, fields)

    def test_changed_edge_without_call_count_change(self):
        rec = self.doc["layouts"]["compact"]
        model = copy.deepcopy(rec["compiler"])
        model["edges"]["split_raw"].remove("split_digest")
        with self.assertRaisesRegex(ValueError, "adjacency"):
            v.equal_edges(rec["target"], model)

    def test_overwritten_result_byte(self):
        for key, (body, fields, pad) in self.compiled.items():
            pc = self.doc["layouts"][key]["compiler"]["stores"][-1][0]
            bad = bytearray(body)
            self.assertEqual(bad[pc + 2], 248)
            bad[pc + 2] = 247
            with self.assertRaisesRegex(ValueError, "result stores"):
                v.project(bytes(bad), key, pad, fields)

    def test_hoisted_pointer(self):
        for key, (body, fields, pad) in self.compiled.items():
            for symbol in ("release_element", "binary_search", "record"):
                altered = copy.deepcopy(fields)
                field, = [r for r in altered if r[3] == symbol]
                field[2] = 0
                with self.assertRaisesRegex(ValueError, "load field"):
                    v.project(body, key, pad, altered)

    def test_exchanged_calls(self):
        for key, (body, fields, pad) in self.compiled.items():
            altered = copy.deepcopy(fields)
            a, = [r for r in altered if r[3] == "split_raw"]
            b, = [r for r in altered if r[3] == "split_digest"]
            a[3], b[3] = b[3], a[3]
            changed = v.project(body, key, pad, altered)
            with self.assertRaisesRegex(ValueError, "adjacency"):
                v.equal_edges(self.doc["layouts"][key]["target"], changed)

    def test_changed_target_call(self):
        for key, (va, n, _) in v.LAYOUTS.items():
            rec = self.doc["layouts"][key]["target"]
            body = bytearray(self.target.body(va, n))
            body[rec["calls"]["begin"] + 1] ^= 1
            with self.assertRaisesRegex(ValueError, "call roles"):
                v.project(bytes(body), key, rec["first_pad"])

    def test_timing_stage(self):
        body, fields, pad = self.compiled["expanded"]
        for stage, pc in enumerate(self.doc["layouts"]["expanded"]["compiler"]["timing"], 1):
            bad = bytearray(body)
            self.assertEqual(bad[pc-4], stage)
            bad[pc-4] = 0
            with self.assertRaisesRegex(ValueError, "timing arguments"):
                v.project(bytes(bad), "expanded", pad, fields)

    def test_registry(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        for name, rec in self.doc["layouts"].items():
            row, = [w for w in windows if w["target"] == "node115"
                    and w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(row["comparison_mode"], "extent-mismatch")
            self.assertEqual(row["source"]["length"], rec["compiler"]["size"])
            self.assertEqual(row["source"]["body_sha256"], rec["compiler"]["sha256"])
            self.assertEqual(row["target_body_sha256"], rec["target"]["sha256"])
            self.assertNotIn("relocations", row)
