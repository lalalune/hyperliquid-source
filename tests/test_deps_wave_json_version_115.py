"""Static controls for #115 serde_json version discrimination."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-deps-wave-json-version"


class JsonVersionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "compare.py"))
        cls.saved = json.loads((PACKET / "records.json").read_bytes())

    def test_digest_bound_replay(self):
        actual = self.m["report"](self.saved["probes"])
        self.assertEqual(self.saved, json.loads(json.dumps(actual)))
        self.assertEqual(sum(len(x[3]) for x in actual["target"]), 372)
        self.assertEqual(len(actual["target"]), 59)
        for key, n, extra in (("142", 39, 9), ("151", 43, 5), ("154", 27, 23)):
            r = actual["results"][key]
            self.assertEqual((len(r["shared"]), len(r["probe_only"])), (n, extra))

    def test_reader_shift_is_not_credited(self):
        older, newer = (self.saved["results"][v] for v in ("151", "154"))
        matched = {(line, col) for f, line, col in older["shared"] if f == "read.rs"}
        self.assertEqual(len(matched), 16)
        self.assertIn((570, 9), matched)
        self.assertFalse(any(f == "read.rs" for f, _, _ in newer["shared"]))
        shifted = {(line - 27, col) for f, line, col in newer["probe_only"] if f == "read.rs"}
        self.assertLessEqual(matched, shifted)

    def test_wrong_column_path_and_duplicate(self):
        sample = [["read.rs", 570, 9, [0x64229e8]]]
        for f, col in (("de.rs", 9), ("read.rs", 10)):
            self.assertFalse(self.m["compare"](sample, [[f, 570, col, []]])["shared"])
        self.assertEqual(len(self.m["compare"](sample * 2, sample)["shared"]), 1)


class EscapedStringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "escape.py"))

    def test_exact_bodies(self):
        blob, report = self.m["replay"](json.loads((PACKET / "compiler.json").read_bytes()))
        self.assertEqual(blob, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(report, json.loads((PACKET / "comparison.json").read_bytes()))
        self.assertEqual([r["after"]["raw_equal_bytes"] for r in report["records"]], [624, 624])
        self.assertEqual([r["after"]["relocation_bytes"] for r in report["records"]], [0, 0])

    def test_corruption(self):
        for key, error in (("source", "unrelated mismatch"), ("helper", "reserve helper")):
            source = json.loads((PACKET / "compiler.json").read_bytes())
            code = bytearray.fromhex(source[key]["body"])
            code[0] ^= 1
            source[key]["body"] = code.hex()
            with self.assertRaisesRegex(ValueError, error):
                self.m["replay"](source)
        source = json.loads((PACKET / "compiler.json").read_bytes())
        key = next(iter(source["tables"]))
        source["tables"][key] = "00" * (len(source["tables"][key]) // 2)
        with self.assertRaisesRegex(ValueError, "escape table pair"):
            self.m["replay"](source)
