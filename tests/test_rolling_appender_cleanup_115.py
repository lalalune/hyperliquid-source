"""Check the appender's placement and failure paths without a Rust build."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-002-i3929-rolling-appender-cleanup")
spec = spec_from_file_location("appender_cleanup", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class AppenderCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = bytes.fromhex(cls.record["raw"])
        cls.fields = cls.record["fields"]

    def test_binding(self):
        r.context(self.image)
        linked, fields = r.place(self.image, self.raw, self.fields)
        self.assertEqual(fields, self.fields)
        self.assertEqual(linked, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(r.digest(linked), self.record["placed_sha256"])
        self.assertEqual(r.digest(self.raw), self.record["raw_sha256"])
        self.assertEqual(r.digest((PACKET / "appender.rs").read_bytes()), self.record["source_sha256"])

    def test_wrong_helper_and_field(self):
        for index, key, value in ((0, "symbol", self.fields[1]["symbol"]),
                                  (3, "symbol", "_rjem_sdallocx"),
                                  (5, "kind", 4), (0, "addend", -8)):
            fields = self.fields.copy()
            fields[index] = {**fields[index], key: value}
            with self.subTest(index=index, key=key), self.assertRaises(ValueError):
                r.place(self.image, self.raw, fields)

    def test_wrong_writer_offset(self):
        altered = bytearray(self.raw)
        self.assertEqual(altered[14], 64)
        altered[14] = 56
        with self.assertRaisesRegex(ValueError, "placed body"):
            r.place(self.image, altered, self.fields)

    def test_unwind(self):
        frame = dict(self.record["frame"])
        for key in ("cfa", "cie", "lsda"):
            frame[key] = bytes.fromhex(frame[key])
        frame["types"] = tuple(frame["types"])
        frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
        frame["sites"] = list(map(tuple, frame["sites"]))
        target = self.image.frame(r.VA)
        r.check_frame(frame, target)
        for key in ("cie", "cfa", "lsda", "sites"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.check_frame({**frame, key: None}, target)


if __name__ == "__main__":
    unittest.main()
