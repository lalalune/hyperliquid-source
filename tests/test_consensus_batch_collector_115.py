"""Owned block batch and cleanup comparison checks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-batch-collector"
spec = importlib.util.spec_from_file_location("batch_collector_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class BatchCollector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.record = json.loads((HERE / "records.json").read_bytes())
        cls.meta = cls.record["comparison"]["compiler"]

    def test_complete_extents(self):
        self.assertEqual(v.compare(self.image, self.raw, self.meta), self.record["comparison"])
        self.assertEqual(len(self.raw), 1996)
        self.assertEqual(len(self.meta["fields"]), 32)
        self.assertEqual(self.image.fdes[v.START]["end"] - v.START, 2060)
        with self.assertRaisesRegex(ValueError, "extents"):
            v.compare(self.image, self.raw + bytes(64), self.meta)

    def test_counts(self):
        s = self.record["cases"]
        self.assertEqual(s["batches"] + s["unsorted_fixture"] + s["niche_fixture"], 12000)
        self.assertEqual(s["batches"], s["tree"] + s["ring"])
        self.assertEqual(s["admitted"], s["callback_0"])
        self.assertEqual(s["admitted"] + s["known_kept"], 7730)

    def test_compiler_roles(self):
        bad = copy.deepcopy(self.meta)
        bad["fields"][0]["symbol"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "symbol"):
            v.compare(self.image, self.raw, bad)

    def test_wrong_second_search(self):
        bad = copy.copy(self.image)
        def read(addr, n):
            data = bytearray(self.image.body(addr, n))
            if addr == v.START:
                data[1267] ^= 1
            return bytes(data)
        bad.body = read
        with self.assertRaisesRegex(ValueError, "node binding"):
            v.compare(bad, self.raw, self.meta)

    def test_helper_code(self):
        for name in v.HELPERS:
            bad = copy.deepcopy(self.meta["helpers"][name])
            data = bytearray.fromhex(bad["body"])
            data[0] ^= 1
            bad["body"] = data.hex()
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "cleanup bytes"):
                v.cleanup(self.image, name, bad)

    def test_helper_unwind(self):
        for name in v.HELPERS:
            bad = copy.deepcopy(self.meta["helpers"][name])
            bad["frame"]["cfa"] = ""
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "cleanup unwind"):
                v.cleanup(self.image, name, bad)

    def test_caller(self):
        for site in (0x231b71c, 0x2e0a56e):
            bad = copy.copy(self.image)
            bad.body = lambda addr, n: bytes(n) if addr == site else self.image.body(addr, n)
            with self.assertRaisesRegex(ValueError, "caller"):
                v.compare(bad, self.raw, self.meta)
