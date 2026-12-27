"""Full-symbol checks for the ordered weight transformation."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-weight-projection"
spec = importlib.util.spec_from_file_location("weight_projection_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class WeightProjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.meta = json.loads((HERE / "compiler.json").read_bytes())

    def test_complete_function(self):
        linked = v.check(self.image, self.raw, self.meta)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        fields = {r["offset"]+j for r in self.meta["fields"] for j in range(4)}
        self.assertEqual(len(fields), 72)
        self.assertEqual(sum(a == b and i not in fields for i, (a, b) in
                             enumerate(zip(self.raw, linked, strict=True))), 1654)

    def test_caller(self):
        for offset, reason in ((0x595d669, "destination"), (0x595d645, "captures"),
                               (0x595d681, "row size")):
            image = copy.copy(self.image)
            def changed(addr, size):
                data = bytearray(self.image.body(addr, size))
                if addr <= offset < addr + size:
                    data[offset-addr] ^= 1
                return bytes(data)
            image.body = changed
            with self.assertRaisesRegex(ValueError, reason):
                v.caller(image)

    def test_partial_object(self):
        with self.assertRaisesRegex(ValueError, "extent"):
            v.place(self.raw[:-1], self.meta)

    def test_wrong_arithmetic(self):
        for offset in (0x5acafcc, 0x5acafdf, 0x5acb30a):
            body = bytearray(self.raw)
            body[offset-v.START] ^= 1
            with self.assertRaisesRegex(ValueError, "placed code"):
                v.check(self.image, body, self.meta)

    def test_wrong_fields(self):
        for attr in ("kind", "addend", "offset"):
            m = copy.deepcopy(self.meta)
            m["fields"][0][attr] += 1
            with self.assertRaisesRegex(ValueError, "compiler field"):
                v.place(self.raw, m)

    def test_changed_symbol(self):
        m = copy.deepcopy(self.meta)
        m["symbols"][4] += "_different"
        with self.assertRaisesRegex(ValueError, "symbol role"):
            v.place(self.raw, m)

    def test_unwind(self):
        m = copy.deepcopy(self.meta)
        m["frame"]["cfa"] += "00000000"
        with self.assertRaisesRegex(ValueError, "unwind"):
            v.check(self.image, self.raw, m)

    def test_changed_slot(self):
        wrong = copy.copy(self.image)
        wrong.slots = dict(self.image.slots)
        wrong.slots[0x64df480] = wrong.slots[0x64df4a0]
        with self.assertRaisesRegex(ValueError, "helper slot"):
            v.check(wrong, self.raw, self.meta)
