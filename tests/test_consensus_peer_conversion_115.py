"""Full-symbol and caller checks for the peer response conversion."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-peer-conversion"
spec = importlib.util.spec_from_file_location("peer_conversion_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class PeerConversion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.meta = json.loads((HERE / "compiler.json").read_bytes())

    def test_full_function(self):
        linked = v.check(self.image, self.raw, self.meta)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        fields = {f["offset"]+i for f in self.meta["fields"] for i in range(4)}
        self.assertEqual(len(fields), 120)
        self.assertEqual(sum(a == b and i not in fields for i, (a, b) in
                             enumerate(zip(self.raw, linked, strict=True))), 1800)
        self.assertEqual(len(self.meta["frame"]["sites"]), 19)

    def test_distinct_vec_drops(self):
        meta = copy.deepcopy(self.meta)
        self.assertEqual(meta["symbols"][0][0], meta["symbols"][15][0])
        meta["symbols"][15] = meta["symbols"][0]
        with self.assertRaisesRegex(ValueError, "symbol group"):
            v.place(self.raw, meta)

    def test_all_placeholders(self):
        for offset, _, _ in v.SITES:
            bad = bytearray(self.raw)
            bad[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "placeholder"):
                v.place(bad, self.meta)

    def test_placement_inputs(self):
        for field in ("offset", "kind", "addend"):
            bad = copy.deepcopy(self.meta)
            bad["fields"][3][field] += 1
            with self.assertRaisesRegex(ValueError, "compiler field"):
                v.place(self.raw, bad)

    def test_caller_slot(self):
        image = copy.copy(self.image)
        image.slots = dict(image.slots)
        image.slots[0x64ebb80] = image.slots[0x64ebb88]
        with self.assertRaisesRegex(ValueError, "slot"):
            v.check(image, self.raw, self.meta)

    def test_run_end_and_floor(self):
        for address in (0x4fae40a, 0x4fae4f2, 0x4fae52d):
            body = bytearray(self.raw)
            body[address-v.START] ^= 1
            with self.assertRaisesRegex(ValueError, "placed function"):
                v.check(self.image, body, self.meta)

    def test_control_must_differ(self):
        with self.assertRaisesRegex(ValueError, "field order control"):
            v.field_order(self.raw, self.raw)

    def test_unwind(self):
        meta = copy.deepcopy(self.meta)
        meta["frame"]["sites"][0][2] += 1
        with self.assertRaisesRegex(ValueError, "unwind"):
            v.check(self.image, self.raw, meta)
