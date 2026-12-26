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
        for key, size, n, count in (("compact", 6470, 21, 44), ("expanded", 6653, 25, 56), ("catchup", 8551, 31, 82)):
            rec = self.doc["layouts"][key]
            self.assertEqual(rec["compiler"]["size"], size)
            for side in ("target", "compiler"):
                row = rec[side]
                self.assertEqual(len(row["calls"]), n)
                self.assertEqual(sum(map(len, row["edges"].values())), count)
                if key == "catchup":
                    self.assertEqual(row["edges"]["save_catchup"], [])
                    self.assertIn("save_catchup", row["edges"]["query_catchup"])
                    self.assertEqual(row["edges"]["prune_digest"], ["select_catchup"])
                    continue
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
            if key == "catchup":
                continue
            for symbol in ("release_element", "binary_search", "record"):
                altered = copy.deepcopy(fields)
                field, = [r for r in altered if r[3] == symbol]
                field[2] = 0
                with self.assertRaisesRegex(ValueError, "load field"):
                    v.project(body, key, pad, altered)

    def test_exchanged_calls(self):
        for key, (body, fields, pad) in self.compiled.items():
            altered = copy.deepcopy(fields)
            a, = [r for r in altered if r[3] == ("prune_raw" if key == "catchup" else "split_raw")]
            b, = [r for r in altered if r[3] == ("prune_digest" if key == "catchup" else "split_digest")]
            a[3], b[3] = b[3], a[3]
            changed = v.project(body, key, pad, altered)
            with self.assertRaisesRegex(ValueError, "adjacency"):
                v.equal_edges(self.doc["layouts"][key]["target"], changed)

    def test_changed_target_call(self):
        for key, (va, n, _) in v.LAYOUTS.items():
            rec = self.doc["layouts"][key]["target"]
            body = bytearray(self.target.body(va, n))
            body[rec["calls"]["start_catchup" if key == "catchup" else "begin"] + 1] ^= 1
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

    def test_queue_and_writer(self):
        for side in ("target", "compiler"):
            edges = self.doc["layouts"]["catchup"][side]["edges"]
            self.assertEqual(edges["start_catchup"], ["pending"])
            self.assertEqual(edges["pending"], ["receipts"])
            self.assertEqual(edges["receipts"], ["apply_catchup"])
            self.assertEqual(edges["create_writer"], ["release_writer"])
            self.assertEqual(edges["release_writer"], ["write_digest"])
            self.assertEqual(edges["lazy"], ["flush"])
            self.assertIn("promote", edges["action_search"])
            self.assertIn("tree_insert", edges["promote"])

    def test_catchup_operands(self):
        for side in ("target", "compiler"):
            info = self.doc["layouts"]["catchup"][side]
            sites = info["catchup"]
            lo, hi = sites["thresholds"]
            body, fields, pad = self.compiled["catchup"]
            if side == "target":
                va, n, _ = v.LAYOUTS["catchup"]
                body, fields, pad = self.target.body(va, n), None, info["first_pad"]
            for pc, value, message in [(sites["queue"], 0x40c0, "pending queue"),
                                       (sites["stride"], 328, "pending stride"),
                                       (lo, 32, "map threshold"), (hi, 64, "map threshold"),
                                       (sites["gate"], 0x32a, "flush gate")]:
                bad = bytearray(body)
                needle = value.to_bytes(4 if value > 255 else 1, "little")
                at = bad.index(needle, pc + 2, pc + 12)
                bad[at] ^= 1
                with self.assertRaisesRegex(ValueError, message):
                    v.project(bytes(bad), "catchup", pad, fields)

    def test_stored_clock(self):
        body, fields, pad = self.compiled["catchup"]
        calls = self.doc["layouts"]["catchup"]["compiler"]["calls"]
        for disp in (0x60, 0x68):
            bad = bytearray(body)
            pc = bad.index(bytes([disp]), calls["start_catchup"] + 6, calls["pending"])
            bad[pc] ^= 1
            with self.assertRaisesRegex(ValueError, "stored clock"):
                v.project(bytes(bad), "catchup", pad, fields)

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
