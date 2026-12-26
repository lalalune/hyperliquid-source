"""Offline regression checks for both state trees at 0x2ac07c0."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

ROOT = Path("research/work-items/RE-012-i3927-two-await-drop")
SPEC = spec_from_file_location("two_await_drop", ROOT / "replay.py")
r = module_from_spec(SPEC)
SPEC.loader.exec_module(r)


class TestTwoAwaitDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.target = cls.image.body(r.START, 239)
        cls.row = json.loads((ROOT / "records.json").read_bytes())
        cls.raw = bytes.fromhex(cls.row["raw"])
        cls.fields = cls.row["relocations"]

    def test_caller_and_placement(self):
        self.assertEqual(r.context(self.image), 0x64ee178)
        self.assertEqual(self.row["target"], r.SHA256)
        self.assertEqual(r.digest(self.raw), self.row["raw_sha256"])
        self.assertEqual(self.row["destinations"], [v[-1] for v in r.FIELDS.values()])
        linked = r.place(self.raw, self.fields, self.target)
        self.assertEqual(linked, (ROOT / "placed.bin").read_bytes())
        self.assertEqual(r.digest(linked), self.row["placed_sha256"])

    def test_split_capture(self):
        other = bytes.fromhex(self.row["split"])
        self.assertEqual(len(other), len(self.raw))
        self.assertEqual([i for i in range(239) if self.raw[i] != other[i]], [106, 116, 163])
        with self.assertRaises(ValueError):
            r.place(other, self.fields, self.target)

    def test_corrupt_object(self):
        for offset in range(239):
            bad = bytearray(self.raw)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                r.place(bad, self.fields, self.target)

    def test_wrong_field(self):
        for ix in range(len(self.fields)):
            for key, value in enumerate((12, 9, "wrong", 0)):
                bad = [list(f) for f in self.fields]
                bad[ix][key] = value
                with self.subTest(field=ix, key=key), self.assertRaises(ValueError):
                    r.place(self.raw, bad, self.target)

    def test_unwind_swap(self):
        frame = dict(self.row["frame"])
        for k in ("cfa", "cie", "lsda"):
            frame[k] = bytes.fromhex(frame[k])
        frame["types"] = tuple(frame["types"])
        frame["sites"] = [tuple(s) for s in frame["sites"]]
        target = self.image.frame(r.START)
        r.check_frame(frame, target)
        frame["sites"][1:3] = [(167, 5, 205, 0), (191, 5, 222, 0)]
        with self.assertRaises(ValueError):
            r.check_frame(frame, target)
