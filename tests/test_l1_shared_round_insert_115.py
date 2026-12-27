"""Offline #3914 round insertion checks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3914-round-insert-115"
spec = importlib.util.spec_from_file_location("round_insert", PKT / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RoundInsert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.raw = (PKT / "insert.bin").read_bytes()
        cls.helpers = json.loads((PKT / "helpers.json").read_bytes())
        cls.doc = json.loads((PKT / "records.json").read_bytes())

    def test_replay(self):
        data, placed = v.report(self.target, self.raw, self.doc["fields"], self.helpers, self.doc["control"])
        self.assertEqual(data, self.doc)
        self.assertEqual(placed, (PKT / "placed.bin").read_bytes())
        self.assertEqual([r["gain"] for r in data["records"]], [4, 20, 30])

    def test_comparator_slot(self):
        for name, helper in self.helpers.items():
            if len(helper["body"]) not in (634, 1550):
                continue
            count = len(helper["fields"])
            start = 0x1d655e0 if count == 1 else 0x24cce40
            raw, wrong = v.search(helper, start, count, self.doc["memcmp"]+8)
            self.assertNotEqual(wrong, self.target.body(start, len(raw)))
            bad = copy.deepcopy(helper)
            bad["fields"][0][3] = "other"
            with self.assertRaisesRegex(ValueError, "memcmp relocations"):
                v.search(bad, start, count, self.doc["memcmp"])

    def test_wrong_iterator(self):
        _, wrong = v.collector(0x238db80)
        right = self.target.body(v.HISTORY, 834)
        diff = {i for i, (a, b) in enumerate(zip(wrong, right, strict=True)) if a != b}
        self.assertTrue(diff & set(range(101, 105)))
        self.assertTrue(diff & set(range(564, 568)))
        self.assertFalse(diff - set(range(101, 105)) - set(range(564, 568)))

    def test_redirected_search(self):
        native = bytearray(self.target.body(v.START, 5216))
        native[0x5f1] ^= 1
        with self.assertRaisesRegex(ValueError, "role"):
            v.calls(native, self.raw, self.doc["fields"])

    def test_registry(self):
        import byte_progress
        rows = {r["start"]: r for r in byte_progress.load_registry(ROOT)["windows"] if r["target"] == "node115"}
        caller = rows[v.START]
        self.assertEqual(caller["comparison_mode"], "extent-mismatch")
        self.assertEqual(caller["source"]["length"], len(self.raw))
        self.assertNotEqual(len(self.raw), caller["end"]-v.START)
        for rec in self.doc["records"]:
            row = rows[rec["start"]]
            self.assertEqual(row["dependency"], "rust-alloc")
            self.assertEqual(row["source"]["body_sha256"], rec["after"])
            self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], rec["before"])
            self.assertNotIn("relocations", row)
