"""Offline replay of the stake vector without a Rust installation."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

P = Path("research/work-items/RE-008-i3926-unjailed-stake-vec-5b7fca0")
spec = spec_from_file_location("unjailed_stake_vec_115", P / "check.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)


class StakeVec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((P / "records.json").read_bytes())
        cls.obj = cls.data["source"]
        cls.image = c.load_target()

    def test_registry_and_references(self):
        data = self.data
        placed = c.replay(self.obj, self.image)
        self.assertEqual(data["node_sha256"], c.SHA256)
        self.assertEqual(data["source_sha256"], c.digest((P / "probe.rs").read_bytes()))
        self.assertEqual(data["original_shim_sha256"], c.digest(c.SHIM.read_bytes()))
        self.assertEqual(data["bindings"], c.BINDINGS)
        self.assertEqual(data["references"], c.plain(c.REFERENCES))
        self.assertEqual(c.plain(self.image.frame(c.START)), data["target_frame"])
        self.assertEqual(placed, (P / "placed.bin").read_bytes())
        self.assertEqual(c.digest(placed), data["placed_sha256"])
        self.assertEqual(c.register(placed), json.loads(Path(c.SHARD).read_bytes()))
        self.assertEqual(self.obj["helpers"]["pull"]["size"], 438)
        self.assertEqual(self.obj["helpers"]["reserve"]["size"], 142)

    def test_controls(self):
        controls = self.data["controls"]
        c.validate_controls(controls, self.image)
        for mode, rec in dict(main=self.obj, **controls).items():
            raw = bytes.fromhex(rec["raw"])
            self.assertEqual(len(raw), rec["size"])
            self.assertEqual(c.digest(raw), rec["sha256"])
            self.assertEqual(c.digest(c.source_text(mode).encode()), rec["app_sha256"])
        for mode in ("direct", "rotate", "narrow"):
            with self.assertRaisesRegex(ValueError, "extent"):
                c.replay(controls[mode], self.image)
        self.assertEqual(controls["padded"]["raw"], self.obj["raw"])
        with self.assertRaisesRegex(ValueError, "alternate search"):
            c.validate_controls(dict(controls, padded=self.obj), self.image)

    def test_reserve(self):
        rec = deepcopy(self.obj)
        rec["reserve"]["frame"]["cfa"] = ""
        with self.assertRaisesRegex(ValueError, "reserve frame"):
            c.replay(rec, self.image)
        rec = deepcopy(self.obj)
        data = bytearray.fromhex(rec["reserve"]["raw"])
        data[0] ^= 1
        rec["reserve"].update(raw=data.hex(), sha256=c.digest(data))
        with self.assertRaisesRegex(ValueError, "reserve nonfields"):
            c.replay(rec, self.image)

    def test_field_positions_and_bytes(self):
        raw = bytes.fromhex(self.obj["raw"])
        placed = c.place(self.obj, c.BINDINGS)
        fields = [(i, 4) for i in c.FIELDS]
        covered = {i+j for i in c.FIELDS for j in range(4)}
        self.assertEqual(len(covered), 28)
        for i, name in c.FIELDS.items():
            bindings = c.BINDINGS.copy()
            bindings[name] += 1
            code = c.place(self.obj, bindings)
            self.assertTrue(c.same_code(raw, fields, code))
            self.assertNotEqual(placed[i:i+4], code[i:i+4])
        for i in range(c.SIZE):
            altered = bytearray(placed)
            altered[i] ^= 1
            self.assertEqual(c.same_code(raw, fields, altered), i in covered)
            self.assertNotEqual(placed, altered)

    def test_metadata(self):
        for column, bad in ((0, 34), (1, 9), (2, "_Unwind_Resume"), (3, -8)):
            rec = deepcopy(self.obj)
            rec["relocations"][0][column] = bad
            with self.assertRaises(ValueError):
                c.place(rec, c.BINDINGS)
        for key in ("cfa", "cie", "lsda", "sites"):
            rec = deepcopy(self.obj)
            rec["frame"][key] = None
            with self.assertRaisesRegex(ValueError, "frame"):
                c.replay(rec, self.image)
