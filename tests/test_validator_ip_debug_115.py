"""Exercise the borrowed tuple placement and reject bad data and bindings."""
import copy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-i11390-validator-ip-debug")
spec = spec_from_file_location("validator_ip_format", PACKET / "replay.py")
m = module_from_spec(spec)
spec.loader.exec_module(m)


class TupleDebug(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = m.load_target()
        cls.obj = json.loads((PACKET / "object.json").read_bytes())

    def test_formatter(self):
        body, log = m.verify(self.image, self.obj)
        self.assertEqual(body, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(log, (PACKET / "offline.log").read_text())

    def test_operands(self):
        self.assertEqual(len(m.ROLES), 16)
        for p in m.ROLES:
            bad = copy.deepcopy(self.obj)
            bad["operands"][str(p)][2] = -3
            with self.subTest(field=p), self.assertRaisesRegex(ValueError, "binding"):
                m.verify(self.image, bad)

    def test_same_layout_other_label(self):
        bad = copy.deepcopy(self.obj)
        bad["roles"]["format"]["data"] = b"\x05User(\xc0\x01)\x00".hex()
        with self.assertRaisesRegex(ValueError, "format template"):
            m.verify(self.image, bad)

    def test_padding_and_direct_method(self):
        bad = copy.deepcopy(self.obj)
        bad["roles"]["padding"]["methods"][2][0] = 32
        with self.assertRaisesRegex(ValueError, "padding methods"):
            m.verify(self.image, bad)
        raw = bytearray.fromhex(self.obj["roles"]["ip"]["data"])
        raw[0] ^= 1
        bad = copy.deepcopy(self.obj)
        bad["roles"]["ip"]["data"] = raw.hex()
        with self.assertRaisesRegex(ValueError, "helper bytes"):
            m.verify(self.image, bad)
