"""Static tests of two cleanup paths, with no Rust toolchain needed."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-i3906-arc-slot-cleanup")
spec = spec_from_file_location("arc_slot", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class SlotCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.arc, cls.frame = json.loads((PACKET / "records.json").read_bytes())["records"]

    def test_placement(self):
        r.context(self.image)
        for row in (self.arc, self.frame):
            va = row["start"]
            linked, fields = r.place(self.image, va, bytes.fromhex(row["raw"]),
                                     row["fields"], self.frame["symbol"])
            self.assertEqual(fields, row["fields"])
            self.assertEqual(r.digest(linked), row["placed_sha256"])
            if va == r.ARC:
                self.assertEqual(linked, (PACKET / "placed.bin").read_bytes())

    def test_bad_binding(self):
        for key, value in (("addend", 4), ("kind", 4), ("symbol", "release_rows")):
            fields = list(self.arc["fields"])
            fields[0] = {**fields[0], key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.place(self.image, r.ARC, bytes.fromhex(self.arc["raw"]), fields, self.frame["symbol"])

    def test_frames(self):
        for row in (self.arc, self.frame):
            target = self.image.frame(row["start"])
            frame = dict(row["frame"])
            for key in ("cfa", "cie", "lsda"):
                frame[key] = bytes.fromhex(frame[key])
            frame["sites"] = list(map(tuple, frame["sites"]))
            frame["types"] = tuple(frame["types"])
            frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
            r.check_frame(row["start"], frame, target)
            for key in ("cfa", "cie", "lsda", "sites"):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    r.check_frame(row["start"], {**frame, key: None}, target)


if __name__ == "__main__":
    unittest.main()
