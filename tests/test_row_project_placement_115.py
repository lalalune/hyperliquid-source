"""Build-free checks of the row callback, including its caller's LSDA."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-i3906-row-project-placement")
spec = spec_from_file_location("row_placement", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class RowPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = (r.OLD / "body.bin").read_bytes()
        cls.fields = cls.doc["field_bindings"]
        cls.frame = dict(cls.doc["frame"])
        for k in ("cie", "cfa"):
            cls.frame[k] = bytes.fromhex(cls.frame[k])

    def test_placed(self):
        self.assertEqual(r.inspect(self.image, self.raw, self.fields, self.frame),
                         (PACKET / "placed.bin").read_bytes())
        self.assertEqual([row["destination"] for row in self.fields], [x[2] for x in r.CALLS])

    def test_wrong_fields(self):
        for i in range(4):
            for k, value in (("kind", 2), ("symbol", "wrong"), ("addend", -8)):
                rel = self.fields.copy()
                rel[i] = {**rel[i], k: value}
                with self.subTest(field=i, key=k), self.assertRaises(ValueError):
                    r.place(self.raw, rel)

    def test_unwind(self):
        for k in ("cie", "cfa", "lsda"):
            with self.subTest(key=k), self.assertRaisesRegex(ValueError, k):
                r.frame_check({**self.frame, k: b"\x01"}, self.image.frame(r.VA))
        sites = list(self.image.frame(r.PARENT)["sites"])
        sites[0] = (105, 11, sites[1][2], 0)
        with self.assertRaisesRegex(ValueError, "caller LSDA"):
            r.context(self.image, sites)
