"""Recheck the recorded #115 object, placements and exception table without rustc."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

P = Path("research/work-items/RE-002-i11390-array-partial-4e2aa80")
spec = spec_from_file_location("array_partial_115", P / "check.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)


class ArrayPartial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = c.load_target()
        cls.records = json.loads((P / "records.json").read_bytes())

    def test_positive_and_threshold(self):
        data = self.records
        self.assertEqual(data["node_sha256"], c.SHA256)
        code = c.replay(data["source"], self.image)
        self.assertEqual(code, (P / "placed.bin").read_bytes())
        outer = c.outer_replay(data["extend"], data["source"]["partial"]["name"], self.image)
        self.assertEqual(outer, (P / "outer.bin").read_bytes())
        self.assertEqual(c.plain(self.image.frame(c.EXTEND)), data["extend_frame"])
        self.assertEqual(c.OUT_BIND, data["outer_bindings"])
        self.assertEqual(data["control"]["extend"]["size"], 178)
        self.assertEqual(c.register(code, outer), json.loads(Path(c.SHARD).read_bytes()))
        self.assertEqual(c.plain(self.image.frame(c.PART)), data["target_frame"])
        self.assertEqual(data["control"]["partial"]["size"], 119)
        self.assertEqual(data["control"]["event"]["body"], data["source"]["event"]["body"])
        with self.assertRaisesRegex(ValueError, "extent"):
            c.replay(data["control"], self.image)

    def test_all_fields_and_all_literal_bytes(self):
        records = self.records["source"]
        original = bytes.fromhex(records["partial"]["body"])
        binding = c.reference(records, self.image)
        fields = [(i, 4) for i in c.FIELDS]
        target = self.image.body(c.PART, 349)
        for i in c.FIELDS:
            key = c.FIELDS[i]
            shifted = dict(binding)
            shifted[key] += 1
            code = c.place(records["partial"], records["event"]["name"], shifted)
            self.assertTrue(c.same_code(original, fields, code))
            self.assertNotEqual(code[i:i+4], target[i:i+4])
        for i in range(349):
            altered = bytearray(target)
            altered[i] ^= 1
            self.assertEqual(c.same_code(original, fields, altered),
                             any(pos <= i < pos + 4 for pos in c.FIELDS))
            self.assertNotEqual(c.place(records["partial"], records["event"]["name"], binding),
                                altered)

    def test_binding_and_frame_controls(self):
        for col, bad in ((0, 60), (1, 4), (2, "_Unwind_Resume"), (3, -8)):
            records = deepcopy(self.records["source"])
            records["partial"]["relocations"][0][col] = bad
            with self.assertRaises(ValueError):
                c.replay(records, self.image)
        for field in ("cfa", "cie", "lsda"):
            records = deepcopy(self.records["source"])
            records["partial"]["frame"][field] = "01" + records["partial"]["frame"][field][2:]
            with self.assertRaisesRegex(ValueError, "frame"):
                c.replay(records, self.image)

    def test_outer_placement(self):
        obj = self.records["extend"]
        partial = self.records["source"]["partial"]["name"]
        original = bytes.fromhex(obj["body"])
        fields = [(i, 4) for i in c.OUT_FIELDS]
        target = self.image.body(c.EXTEND, 251)
        for i, key in c.OUT_FIELDS.items():
            shifted = dict(c.OUT_BIND)
            shifted[key] += 1
            code = c.outer_place(obj, partial, shifted)
            self.assertTrue(c.same_code(original, fields, code))
            self.assertNotEqual(code[i:i+4], target[i:i+4])
        for i in range(251):
            altered = bytearray(target)
            altered[i] ^= 1
            self.assertEqual(c.same_code(original, fields, altered),
                             any(pos <= i < pos + 4 for pos in c.OUT_FIELDS))
            self.assertNotEqual(c.outer_place(obj, partial, c.OUT_BIND), altered)
        with self.assertRaisesRegex(ValueError, "extent"):
            c.outer_replay(self.records["control"]["extend"], partial, self.image)
        for field in ("cfa", "cie", "lsda"):
            bad = deepcopy(obj)
            bad["frame"][field] = "07" + obj["frame"][field][2:]
            with self.assertRaisesRegex(ValueError, "frame"):
                c.outer_replay(bad, partial, self.image)
