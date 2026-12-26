"""Tests run against the pinned image and captured Rust ET_REL fields."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

ROOT = Path("research/work-items/RE-001-i3906-traced-outer-drop")
SPEC = spec_from_file_location("outer_drop", ROOT / "replay.py")
r = module_from_spec(SPEC)
SPEC.loader.exec_module(r)


class TracedOuterDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = r.load_target()
        cls.row = json.loads((ROOT / "records.json").read_bytes())
        cls.raw = bytes.fromhex(cls.row["raw"])
        cls.rel = cls.row["relocations"]
        cls.target = cls.im.body(r.START, r.SIZE)

    def test_two_calls(self):
        self.assertEqual(r.context(self.im), (0x15dd140, 0x64ee178))

    def test_relocation(self):
        self.assertEqual(self.row["target"], r.SHA256)
        self.assertEqual(r.digest(self.raw), self.row["raw_sha256"])
        self.assertEqual(sum(a == b for a, b in zip(self.target, self.raw)), 288)
        placed = r.place(self.raw, self.rel, self.target)
        self.assertEqual(placed, (ROOT / "placed.bin").read_bytes())
        self.assertEqual(r.digest(placed), self.row["placed_sha256"])

    def test_corruption(self):
        for i in range(len(self.raw)):
            bad = bytearray(self.raw)
            bad[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                r.place(bad, self.rel, self.target)

    def test_metadata(self):
        for i in range(13):
            for j, value in enumerate((8, 2, "other", 4)):
                bad = [list(x) for x in self.rel]
                bad[i][j] = value
                with self.subTest(i=i, j=j), self.assertRaises(ValueError):
                    r.place(self.raw, bad, self.target)

    def test_unwind(self):
        frame = dict(self.row["frame"])
        for k in ("cie", "cfa", "lsda"):
            frame[k] = bytes.fromhex(frame[k])
        frame["types"] = tuple(frame["types"])
        frame["sites"] = [tuple(x) for x in frame["sites"]]
        frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
        target = self.im.frame(r.START)
        r.check_frame(frame, target)
        for key in ("cie", "cfa", "lsda"):
            bad = {**frame, key: frame[key][:-1] + bytes([frame[key][-1] ^ 1])}
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.check_frame(bad, target)
        frame["sites"][0] = (66, 5, 199, 0)
        with self.assertRaises(ValueError):
            r.check_frame(frame, target)


class PlainOuterDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        from unittest.mock import patch
        spec = spec_from_file_location("plain_drop", ROOT / "plain.py")
        cls.p = module_from_spec(spec)
        with patch.dict(sys.modules, {"replay": r}):
            spec.loader.exec_module(cls.p)
        cls.im = r.load_target()
        cls.row = json.loads((ROOT / "plain.json").read_bytes())
        cls.raw = bytes.fromhex(cls.row["raw"])
        cls.target = cls.im.body(cls.p.START, cls.p.SIZE)

    def test_callers_and_placement(self):
        p = self.p
        self.assertEqual(r.context(self.im, p.CELLS, p.START, p.STAGE), (0x15dcf40, 0x64ee178))
        self.assertEqual(self.row["bindings"], p.DEST)
        self.assertEqual(sum(a == b for a, b in zip(self.target, self.raw)), 367)
        self.assertEqual(p.place(self.raw, self.row["relocations"], self.target),
                         (ROOT / "plain.bin").read_bytes())

    def test_merged_symbol(self):
        with self.assertRaisesRegex(ValueError, "binding"):
            self.p.place(self.raw, self.row["control"], self.target)

    def test_reversed_helpers(self):
        rel = [list(x) for x in self.row["relocations"]]
        i, j = [k for k, x in enumerate(rel) if x[0] in (366, 388)]
        rel[i][2], rel[j][2] = rel[j][2], rel[i][2]
        with self.assertRaisesRegex(ValueError, "binding"):
            self.p.place(self.raw, rel, self.target)

    def test_plain_corruption(self):
        for i in range(len(self.raw)):
            bad = bytearray(self.raw)
            bad[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                self.p.place(bad, self.row["relocations"], self.target)
