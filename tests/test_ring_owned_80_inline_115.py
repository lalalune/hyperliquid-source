"""Offline replay for two 80-byte ring collector instances."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

P = Path("research/work-items/RE-002-i11390-ring-owned-80-inline")
spec = spec_from_file_location("ring_owned_inline", P / "check.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)


class RingOwnedInline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((P / "records.json").read_bytes())
        cls.obj = cls.data["source"]
        cls.image = c.load_target()

    def test_replay_and_registry(self):
        self.assertEqual(self.data["node_sha256"], c.SHA256)
        placed = {}
        results = []
        for start in c.CASES:
            placed[start], case = c.replay(self.obj, self.image, start)
            results.append(case)
            self.assertEqual(placed[start], (P / f"{start:x}.bin").read_bytes())
        self.assertEqual(results, self.data["results"])
        self.assertEqual(c.register(placed), json.loads(Path(c.SHARD).read_bytes()))
        sizes = {c.role(sym): n for sym, n in self.obj["local_drop_sizes"].items()}
        self.assertEqual(sizes, {"slice": 247, "vec": 437})

    def test_sources_and_controls(self):
        controls = self.data["controls"]
        c.validate_controls(controls)
        for mode, rec in dict(main=self.obj, **controls).items():
            hashes = {key: c.digest(value) for key, value in c.sources(mode).items()}
            self.assertEqual(hashes, rec["source_sha256"])
        for control in controls.values():
            for start in c.CASES:
                with self.assertRaisesRegex(ValueError, "extent"):
                    c.replay(control, self.image, start)
        with self.assertRaisesRegex(ValueError, "control extent"):
            c.validate_controls(dict(controls, single=self.obj))

    def test_each_byte(self):
        fields = [(i, 4) for i in sorted(c.FIELDS)]
        raw = bytes.fromhex(self.obj["raw"])
        covered = {i+j for i in c.FIELDS for j in range(4)}
        self.assertEqual(len(covered), 80)
        for start in c.CASES:
            placed = c.place(self.obj, start, c.bindings(start))
            for i in range(c.SIZE):
                edited = bytearray(placed)
                edited[i] ^= 1
                self.assertEqual(c.same_code(raw, fields, edited), i in covered)
                self.assertNotEqual(placed, edited)

    def test_binding_and_crossed_drop_pairs(self):
        for start in c.CASES:
            bound = c.bindings(start)
            other = c.bindings(next(v for v in c.CASES if v != start))
            expected = self.image.body(start, c.SIZE)
            for i, key in c.FIELDS.items():
                altered = bound.copy()
                altered[key] += 1
                placed = c.place(self.obj, start, altered)
                self.assertNotEqual(placed[i:i+4], expected[i:i+4])
            for name in ("slice", "vec"):
                placed = c.place(self.obj, start, dict(bound, **{name: other[name]}))
                self.assertNotEqual(placed, expected)
                for i, key in c.FIELDS.items():
                    self.assertEqual(placed[i:i+4] != expected[i:i+4], name == key)

    def test_symbol_kinds_and_unwind(self):
        start = next(iter(c.CASES))
        for column, bad in ((0, 51), (1, 4), (2, "_Unwind_Resume"), (3, -8)):
            rec = deepcopy(self.obj)
            rec["relocations"][0][column] = bad
            with self.assertRaises(ValueError):
                c.place(rec, start, c.bindings(start))
        for key in ("cfa", "cie", "lsda", "filters", "sites"):
            rec = deepcopy(self.obj)
            rec["frame"][key] = None
            with self.assertRaisesRegex(ValueError, "frame"):
                c.replay(rec, self.image, start)
