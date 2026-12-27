"""Full-symbol checks for the consensus updater launcher."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-updater-launch"
spec = importlib.util.spec_from_file_location("updater_launch_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class UpdaterLaunch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.meta = json.loads((HERE / "compiler.json").read_bytes())

    def test_full_launch(self):
        linked = v.check(self.image, self.raw, self.meta)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        mask = {f["offset"]+i for f in self.meta["fields"] for i in range(4)}
        self.assertEqual(len(mask), 92)
        self.assertEqual(sum(x == y and i not in mask for i, (x, y) in
                             enumerate(zip(self.raw, linked, strict=True))), 381)

    def test_truncated(self):
        with self.assertRaisesRegex(ValueError, "extent"):
            v.place(self.raw[:-1], self.meta)

    def test_bad_relocations(self):
        for key in ("offset", "kind", "addend"):
            bad = copy.deepcopy(self.meta)
            bad["fields"][1][key] += 1
            with self.assertRaisesRegex(ValueError, "field"):
                v.place(self.raw, bad)

    def test_changed_operation(self):
        for i in (36, 114, 312, 414, 431):
            bad = bytearray(self.raw)
            bad[i] ^= 1
            with self.assertRaisesRegex(ValueError, "placed code"):
                v.check(self.image, bad, self.meta)

    def test_changed_symbol(self):
        bad = copy.deepcopy(self.meta)
        bad["symbols"][0] = "wrong"
        with self.assertRaisesRegex(ValueError, "symbol"):
            v.place(self.raw, bad)

    def test_nonzero_placeholder(self):
        bad = bytearray(self.raw)
        bad[89] = 1
        with self.assertRaisesRegex(ValueError, "placeholder"):
            v.place(bad, self.meta)

    def test_changed_unwind(self):
        for key in ("sites", "cfa", "lsda"):
            bad = copy.deepcopy(self.meta)
            bad["frame"][key] = None
            with self.assertRaisesRegex(ValueError, "unwind"):
                v.check(self.image, self.raw, bad)

    def test_wrong_poll(self):
        bad = copy.copy(self.image)
        bad.slots = dict(self.image.slots)
        bad.slots[0x64b8fb8] = bad.slots[0x64b8fa0]
        with self.assertRaisesRegex(ValueError, "node relocation"):
            v.check(bad, self.raw, self.meta)
