"""Replay RE-001 #3906 from the archived pre-link object fields."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

PKT = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3906-bug-alert-reader"
spec = importlib.util.spec_from_file_location("bug_alert_reader", PKT / "replay.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


class AlertReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = reader.load_target()
        cls.doc = json.loads((PKT / "records.json").read_bytes())
        cls.raw = (PKT / "raw.bin").read_bytes()

    def test_symbol_and_fields(self):
        reader.context(self.image)
        d = self.doc
        self.assertIn("BugAlertAck", d["symbol"])
        self.assertEqual(d["target_sha256"], reader.SHA256)
        self.assertEqual(d["equal_before"], 2385)
        self.assertEqual(len(d["frame"]["sites"]), 29)
        actual = reader.reconstruct(self.image, self.raw, d["fields"], d["frame"])
        self.assertEqual(actual, (PKT / "placed.bin").read_bytes())
        self.assertEqual(reader.digest(actual), d["placed_sha256"])

    def test_wrong_bindings(self):
        # Each alternate destination is valid in isolation.
        for pos, alternate in [(118, "0x1575400"), (315, "0x64df4a0"), (1474, "0x456640")]:
            fields = deepcopy(self.doc["fields"])
            next(f for f in fields if f["offset"] == pos)["destination"] = alternate
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                reader.reconstruct(self.image, self.raw, fields, self.doc["frame"])

    def test_wrong_rela(self):
        for key, wrong in (("offset", 119), ("kind", 9), ("addend", 0), ("width", 8)):
            fields = deepcopy(self.doc["fields"])
            fields[0][key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.reconstruct(self.image, self.raw, fields, self.doc["frame"])

    def test_wrong_frame_and_body(self):
        frame = deepcopy(self.doc["frame"])
        frame["sites"][1][2] += 1
        with self.assertRaisesRegex(ValueError, "unwind"):
            reader.reconstruct(self.image, self.raw, self.doc["fields"], frame)
        for pos in (0, 118, len(self.raw)-1):
            body = bytearray(self.raw)
            body[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "compiler body"):
                reader.reconstruct(self.image, body, self.doc["fields"], self.doc["frame"])
