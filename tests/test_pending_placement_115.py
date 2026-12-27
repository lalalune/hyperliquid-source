import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-pending-placement"
spec = importlib.util.spec_from_file_location("pending_placement_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.obj = v.compiler()
        sec = cls.image.secs[".rodata"]
        cls.base = sec["address"]
        cls.data = cls.image.data[sec["offset"]:sec["offset"] + sec["size"]]

    def peer(self, addr, size):
        self.assertTrue(any(p <= addr and addr + size <= self.image.fdes[p]["end"]
                            for p in (0x4210E00, 0x3BE11D0)))
        return self.image.body(addr, size)

    def predict(self, obj=None, read=None, data=None, slots=None):
        return v.predict(obj or self.obj, read or self.peer, self.base,
                         self.data if data is None else data,
                         self.image.slots if slots is None else slots)

    def test_withheld_function(self):
        linked, values, choices = self.predict()
        self.assertEqual(len(values), 15)
        self.assertEqual(len(choices), 5)
        self.assertEqual(linked, self.image.body(v.START, v.SIZE))
        self.assertEqual(v.calculate(self.image), json.loads((PACKET / "records.json").read_bytes()))

    def test_missing_field_and_changed_addend(self):
        for key in ("offset", "kind", "addend"):
            obj = copy.deepcopy(self.obj)
            obj["relocations"][6][key] += 1
            with self.assertRaisesRegex(ValueError, "compiler fields"):
                self.predict(obj)
        obj = copy.deepcopy(self.obj)
        obj["relocations"].pop()
        with self.assertRaisesRegex(ValueError, "compiler fields"):
            self.predict(obj)

    def test_wrong_peer(self):
        def changed(addr, size):
            data = self.peer(addr, size)
            if addr == 0x4210E00 + 224:
                return bytes([data[0] ^ 1]) + data[1:]
            return data
        linked, _, _ = self.predict(read=changed)
        self.assertNotEqual(linked, self.image.body(v.START, v.SIZE))
        with self.assertRaisesRegex(ValueError, "peer instruction"):
            self.predict(read=lambda p, n: bytes(n))

    def test_corrupt_table_and_day(self):
        _, values, _ = self.predict()
        for offset in (887, 468):
            data = bytearray(self.data)
            data[values[offset] - self.base] ^= 1
            with self.assertRaises(ValueError):
                self.predict(data=data)

    def test_ambiguous_tables(self):
        with self.assertRaises(ValueError):
            v.nearest([7, 13], 10)
        with self.assertRaises(ValueError):
            v.nearest([], 10)
        self.assertEqual(v.nearest([7, 14], 10), 7)

    def test_division_slot(self):
        for slots in ({}, {1: "0x63efec0", 2: "0x63efec0"}):
            with self.assertRaisesRegex(ValueError, "division slot"):
                self.predict(slots=slots)

    def test_nonzero_placeholder(self):
        obj = copy.deepcopy(self.obj)
        data = bytearray.fromhex(obj["body"])
        data[77] = 1
        obj["body"] = data.hex()
        with self.assertRaisesRegex(ValueError, "nonzero placeholder"):
            self.predict(obj)
