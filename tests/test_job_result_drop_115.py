"""Tests run against the pinned image and captured Rust ET_REL fields."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

ROOT = Path("research/work-items/RE-002-i11390-job-result-drop")
SPEC = spec_from_file_location("old_job", ROOT / "replay.py")
r = module_from_spec(SPEC)
SPEC.loader.exec_module(r)


class JobDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = r.load_target()
        cls.row = json.loads((ROOT / "records.json").read_bytes())
        cls.raw = bytes.fromhex(cls.row["raw"])
        cls.rel = cls.row["relocations"]
        cls.target = cls.im.body(r.START, r.SIZE)

    def test_overwrite(self):
        self.assertEqual(r.context(self.im), (0x5644040, 0x64ee178))

    def test_relocation(self):
        self.assertEqual(self.row["target"], r.SHA256)
        self.assertEqual(r.digest(self.raw), self.row["raw_sha256"])
        self.assertEqual(sum(a == b for a, b in zip(self.target, self.raw)), 332)
        placed = r.place(self.raw, self.rel, self.target, self.row["pair"][0])
        self.assertEqual(placed, (ROOT / "placed.bin").read_bytes())
        self.assertEqual(r.digest(placed), self.row["placed_sha256"])

    def test_corruption(self):
        for i in range(len(self.raw)):
            bad = bytearray(self.raw)
            bad[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                r.place(bad, self.rel, self.target, self.row["pair"][0])

    def test_metadata(self):
        for i in range(7):
            for j, value in enumerate((8, 2, "other", 4)):
                bad = [list(x) for x in self.rel]
                bad[i][j] = value
                with self.subTest(i=i, j=j), self.assertRaises(ValueError):
                    r.place(self.raw, bad, self.target, self.row["pair"][0])

    def test_unwind(self):
        frame = dict(self.row["frame"])
        for k in ("cie", "cfa", "lsda"):
            frame[k] = bytes.fromhex(frame[k])
        frame["types"] = tuple(frame["types"])
        frame["sites"] = [tuple(x) for x in frame["sites"]]
        target = self.im.frame(r.START)
        r.check_frame(frame, target)
        for key in ("cie", "cfa", "lsda"):
            bad = {**frame, key: frame[key][:-1] + bytes([frame[key][-1] ^ 1])}
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.check_frame(bad, target)
        frame["sites"][0] = (66, 5, 199, 0)
        with self.assertRaises(ValueError):
            r.check_frame(frame, target)

    def test_tags(self):
        r.check_tags(self.row["tags"])
        for name, (i, _) in r.WRITES.items():
            altered = dict(self.row["tags"])
            code = bytearray.fromhex(altered[name])
            code[i] ^= 1
            altered[name] = code.hex()
            with self.subTest(name=name), self.assertRaises(ValueError):
                r.check_tags(altered)
