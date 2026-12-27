"""Offline replay of the L1Map values collector without a Rust installation."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

P = Path("research/work-items/RE-002-i11390-ring-values-3d73430")
spec = spec_from_file_location("ring_values_115", P / "check.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)


class RingValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((P / "records.json").read_bytes())
        cls.obj = cls.data["source"]
        cls.image = c.load_target()

    def test_object_and_registry(self):
        data = self.data
        placed, counts = c.replay(self.obj, self.image)
        self.assertEqual(data["node_sha256"], c.SHA256)
        self.assertEqual(data["source_sha256"], c.digest((P / "probe.rs").read_bytes()))
        self.assertEqual(data["shim_sha256"], c.digest(c.SHIM.read_bytes()))
        self.assertEqual(data["bindings"], c.BINDINGS)
        self.assertEqual(counts, data["raw_counts"])
        self.assertEqual(c.plain(self.image.frame(c.START)), data["target_frame"])
        self.assertEqual(placed, (P / "placed.bin").read_bytes())
        self.assertEqual(c.digest(placed), data["placed_sha256"])
        self.assertEqual(c.register(placed), json.loads(Path(c.SHARD).read_bytes()))

    def test_alternate_builds(self):
        for key, size in (("units16", 2192), ("words8", 2215)):
            rec = self.data["controls"][key]
            self.assertEqual(rec["size"], size)
            self.assertEqual(c.digest(bytes.fromhex(rec["raw"])), rec["sha256"])
            with self.assertRaisesRegex(ValueError, "extent"):
                c.validate(rec, self.image, "collect", c.START, c.SIZE)

    def test_every_field_and_literal(self):
        raw = bytes.fromhex(self.obj["collect"]["raw"])
        placed = c.place(self.obj, c.BINDINGS)
        fields = [(i, 4) for i in sorted(c.FIELDS)]
        claimed = {i+j for i in c.FIELDS for j in range(4)}
        self.assertEqual(len(claimed), 104)
        for i, name in c.FIELDS.items():
            bindings = c.BINDINGS.copy()
            bindings[name] += 1
            code = c.place(self.obj, bindings)
            self.assertTrue(c.same_code(raw, fields, code))
            self.assertNotEqual(placed[i:i+4], code[i:i+4])
        for i in range(c.SIZE):
            altered = bytearray(placed)
            altered[i] ^= 1
            self.assertEqual(c.same_code(raw, fields, altered), i in claimed)
            self.assertNotEqual(placed, altered)

    def test_symbol_kinds_and_frame(self):
        for col, bad in ((0, 283), (1, 4), (2, "_Unwind_Resume"), (3, -8)):
            records = deepcopy(self.obj)
            records["collect"]["relocations"][0][col] = bad
            with self.assertRaises(ValueError):
                c.place(records, c.BINDINGS)
        for key in self.obj:
            for part in ("cfa", "cie", "lsda"):
                records = deepcopy(self.obj)
                record = records[key]["frame"]
                record[part] = "01"
                with self.assertRaisesRegex(ValueError, "frame"):
                    c.replay(records, self.image)
