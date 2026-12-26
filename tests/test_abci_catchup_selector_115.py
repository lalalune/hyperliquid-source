"""Structural controls for the partial ABCI catch-up selector (#3923)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-catchup-selector-115"
spec = importlib.util.spec_from_file_location("catchup_selector", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class CatchupSelector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.functions = v.load_saved()
        cls.saved = json.loads((PACKET / "records.json").read_bytes())

    def test_complete_extents_no_aligned_credit(self):
        observed, body = v.report(self.target, self.functions)
        self.assertEqual(self.saved, observed)
        self.assertEqual(observed["comparison_mode"], "extent-mismatch")
        self.assertIsNone(observed["aligned_bytes"])
        self.assertEqual(len(body), 7982)
        self.assertEqual(observed["target"]["size"], 8099)
        self.assertEqual(observed["target"]["calls"], 170)
        self.assertEqual(observed["compiler"]["calls"], 162)
        self.assertEqual(observed["target"]["instructions"], 1688)
        self.assertEqual(observed["compiler"]["instructions"], 1673)
        self.assertFalse(v.signature(self.functions)["separate_map_inserts"])

    def test_distinct_history_paths(self):
        for key, short in (("target", 0), ("compiler", 5)):
            info = self.saved[key]
            self.assertEqual([(g["count"], g["short"]) for g in info["iterators"]], [(45, short), (46, short)])
            self.assertEqual(len({g["exit"] for g in info["iterators"]}), 2)
            self.assertEqual(len({g["destination"] for g in info["iterators"]}), 2)
        bad = copy.deepcopy(self.saved["target"])
        bad["iterators"][0]["destination"] = v.STEPS[1]
        with self.assertRaisesRegex(ValueError, "history targets"):
            v.validate(bad, True)

    def test_reject_wrong_order_and_count(self):
        for change in ("count", "swap"):
            bad = copy.deepcopy(self.saved["compiler"])
            if change == "count":
                next(r for r in bad["selected"] if r["role"] == "step")["count"] -= 1
            else:
                a, b = [r for r in bad["selected"] if r["role"] in ("save", "link")]
                a["role"], b["role"] = b["role"], a["role"]
            with self.assertRaisesRegex(ValueError, "effect order"):
                v.validate(bad, False)

    def test_reject_changed_call_and_exit(self):
        name = self.saved["compiler_symbol"]
        body, fields = self.functions[name]
        pc = self.saved["compiler"]["iterators"][0]["first"]
        altered = bytearray(body)
        altered[pc + 5] ^= 1
        with self.assertRaises(ValueError):
            v.analyze(bytes(altered), fields)
        bad = [r for r in fields if r[0] != pc + 1]
        with self.assertRaisesRegex(ValueError, "direct call relocation"):
            v.analyze(body, bad)

    def test_both_helper_bodies(self):
        for group in self.saved["compiler"]["iterators"]:
            name = group["destination"]
            body, rel = self.functions[name]
            self.assertEqual(len(body), 74)
            for index in range(len(body)):
                changed = bytearray(body)
                changed[index] ^= 1
                bad = dict(self.functions)
                bad[name] = (bytes(changed), rel)
                with self.assertRaisesRegex(ValueError, "iterator"):
                    v.helper_checks(self.target, bad, self.saved["compiler"])

    def test_compiler_controls(self):
        controls = json.loads((PACKET / "controls.json").read_bytes())
        self.assertEqual(len(controls["outlined"]["separate_map_inserts"]), 2)
        self.assertEqual(controls["short"]["steps"], [44, 45])
        self.assertEqual(controls["swapped"]["steps"], [46, 45])

    def test_registry(self):
        import byte_progress
        rows = [r for r in byte_progress.load_registry(ROOT)["windows"]
                if r["target"] == "node115" and r["start"] < v.END and v.VA < r["end"]]
        row, = rows
        self.assertEqual((row["start"], row["end"], row["component"]), (v.VA, v.END, "abci"))
        self.assertEqual(row["comparison_mode"], "extent-mismatch")
        self.assertFalse(row.get("relocations"))
        self.assertEqual(row["source"]["body_sha256"], self.saved["compiler"]["sha256"])
        self.assertEqual(row["source"]["length"], self.saved["compiler"]["size"])
        self.assertEqual(row["target_body_sha256"], self.saved["target"]["sha256"])
