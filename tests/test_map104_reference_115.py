"""Replay the 104-byte map reference formatter without a toolchain."""
import copy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-i11390-map104-reference")
spec = spec_from_file_location("map104_replay", PACKET / "replay.py")
m = module_from_spec(spec)
spec.loader.exec_module(m)


class ReferenceFormatter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = m.load_target()
        cls.record = json.loads((PACKET / "object.json").read_bytes())

    def test_placed_and_mutations(self):
        linked, log = m.verify(self.image, self.record)
        self.assertEqual(linked, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(log, (PACKET / "offline.log").read_text())
        self.assertEqual(log.count("rejected +1"), 6)

    def test_bad_bindings(self):
        for pos, field, value, message in (
            ("23", "data", "7d", "constant"),
            ("246", "helper", "00", "entries identity"),
            ("310", "path", "00", "path"),
            ("321", "kind", 4, "RELA"),
        ):
            with self.subTest(pos=pos):
                bad = copy.deepcopy(self.record)
                bad["bindings"][pos][field] = value
                with self.assertRaisesRegex(ValueError, message):
                    m.verify(self.image, bad)

    def test_bad_cfa_and_stride(self):
        with self.assertRaisesRegex(ValueError, "cfa"):
            m.verify(self.image, {**self.record, "cfa": "00"})
        raw = bytearray.fromhex(self.record["code"])
        self.assertEqual(raw[0xA4], 104)
        raw[0xA4] = 24
        with self.assertRaisesRegex(ValueError, "placed comparison"):
            m.verify(self.image, {**self.record, "code": raw.hex()})
