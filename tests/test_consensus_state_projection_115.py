"""Checks for the state projection and its unequal compiler extent."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-state-projection"
spec = importlib.util.spec_from_file_location("state_projection_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class StateProjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.cpu_image = v.replay.x.Image(cls.image.data)
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.record = json.loads((HERE / "records.json").read_text())
        cls.meta = cls.record["comparison"]["source"]

    def test_cases(self):
        lines, seen = v.replay.cases(self.image.data)
        self.assertEqual(lines, self.record["cases"])
        self.assertEqual(seen, self.record["visited"])
        self.assertEqual(len(lines), 36)
        self.assertEqual(sum(len(line.split()) - 3 for line in lines), 144)

    def test_complete_extents(self):
        self.assertEqual(v.check(self.image, self.raw, self.meta), self.record["comparison"])
        self.assertEqual(len(self.raw), 2305)
        self.assertEqual(self.image.fdes[v.START]["end"] - v.START, 2298)
        with self.assertRaisesRegex(ValueError, "unequal extents"):
            v.check(self.image, self.raw[:2298], self.meta)

    def test_caller(self):
        for site in (0x4d54589, 0x2e132b8):
            image = copy.copy(self.image)
            image.body = lambda addr, n: bytes(n) if addr == site else self.image.body(addr, n)
            with self.assertRaisesRegex(ValueError, "caller"):
                v.check(image, self.raw, self.meta)

    def test_width_and_offsets(self):
        for addr, byte, reason in ((0x5b9fe7f, 80, "input timestamp"), (0x5ba02c2, 64, "age"),
                                   (0x5ba0194, 56, "extra payload"), (0x5ba05c5, 12, "output key"),
                                   (0x5b9ff8c, 16, "key width")):
            with self.subTest(addr=hex(addr)), self.assertRaisesRegex(ValueError, reason):
                v.replay.fixture(self.cpu_image, 8, False, True, {addr: byte})

    def test_divisor(self):
        meta = copy.deepcopy(self.meta)
        meta["fields"][2]["double"] = "0000000080842e41"
        with self.assertRaisesRegex(ValueError, "time constant"):
            v.check(self.image, self.raw, meta)

    def test_altered_field(self):
        for field in ("offset", "kind", "addend"):
            meta = copy.deepcopy(self.meta)
            meta["fields"][0][field] += 1
            with self.assertRaisesRegex(ValueError, "compiler field"):
                v.check(self.image, self.raw, meta)

    def test_slot(self):
        image = copy.copy(self.image)
        image.slots = dict(image.slots)
        image.slots[0x64e0fc0] = image.slots[0x64df480]
        with self.assertRaisesRegex(ValueError, "helper slot"):
            v.check(image, self.raw, self.meta)

    def test_unwind(self):
        meta = copy.deepcopy(self.meta)
        meta["frame"]["range"] = 2298
        with self.assertRaisesRegex(ValueError, "unwind"):
            v.check(self.image, self.raw, meta)
