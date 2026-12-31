"""The consensus address and round collector is a different-length comparison."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-round-collector"
spec = importlib.util.spec_from_file_location("round_collector_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Changed:
    def __init__(self, image, address):
        self.base = image
        self.address = address
        self.fdes, self.data, self.secs, self.slots = image.fdes, image.data, image.secs, image.slots

    def body(self, addr, length):
        raw = self.base.body(addr, length)
        if addr <= self.address < addr + length:
            i = self.address - addr
            return raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
        return raw

    def frame(self, addr):
        return self.base.frame(addr)


class Collector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.report = json.loads((HERE / "records.json").read_bytes())
        cls.meta = cls.report["object"]

    def test_complete_bodies(self):
        self.assertEqual(v.compare(self.image, self.raw, self.meta), self.report)
        self.assertEqual(len(self.raw), 1270)
        self.assertEqual(v.END-v.START, 1271)
        self.assertEqual(len(self.meta["fields"]), 11)

    def test_both_callers_and_builders(self):
        for _, collect, build in v.CALLERS:
            for site in (collect, build):
                with self.assertRaisesRegex(ValueError, "caller destinations"):
                    v.callers(Changed(self.image, site+1))

    def test_every_binding(self):
        for i, (off, pos, *_) in enumerate(v.SITES):
            with self.subTest(pos=pos):
                with self.assertRaisesRegex(ValueError, "binding"):
                    v.compare(Changed(self.image, v.START+pos), self.raw, self.meta)
                altered = bytearray(self.raw)
                altered[off] = 1
                with self.assertRaisesRegex(ValueError, "placeholder"):
                    v.compare(self.image, bytes(altered), self.meta)
                meta = copy.deepcopy(self.meta)
                del meta["fields"][i]
                with self.assertRaisesRegex(ValueError, "compiler fields"):
                    v.compare(self.image, self.raw, meta)

    def test_no_padding_or_retargeting(self):
        for source in (self.raw[:-1], self.raw + bytes(1)):
            with self.assertRaisesRegex(ValueError, "different extents"):
                v.compare(self.image, source, self.meta)
        for pos in (68, 113):
            altered = bytearray(self.raw)
            altered[pos] ^= 8
            with self.assertRaisesRegex(ValueError, "branch destination"):
                v.compare(self.image, bytes(altered), self.meta)

    def test_geometry_and_cleanup(self):
        for pos, label in ((75, "ring row"), (82, "ring row"), (148, "tag comparison"),
                           (340, "tag reload"), (450, "output row"), (987, "tree layout"),
                           (1185, "instruction"), (1269, "cleanup sequence")):
            with self.subTest(pos=pos):
                altered = bytearray(self.raw)
                altered[pos] ^= 1
                with self.assertRaisesRegex(ValueError, label):
                    v.compare(self.image, bytes(altered), self.meta)

    def test_unwind_is_not_equal(self):
        meta = copy.deepcopy(self.meta)
        meta["frame"]["sites"] = self.report["target_sites"]
        with self.assertRaisesRegex(ValueError, "exception difference"):
            v.compare(self.image, self.raw, meta)

    def test_registry_is_unmatched(self):
        window, = json.loads((HERE / "windows.json").read_bytes())["windows"]
        self.assertEqual(window["comparison_mode"], "extent-mismatch")
        self.assertEqual(window["source"]["length"], len(self.raw))
        self.assertEqual(window["source"]["body_sha256"], v.digest(self.raw))
        self.assertEqual((window["start"], window["end"]), (v.START, v.END))
        self.assertIsNone(window.get("relocations"))
        self.assertNotIn("raw_equal_bytes", window)
