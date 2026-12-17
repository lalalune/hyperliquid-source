"""Static #115 serializer helper groups and independent panic locations."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-008-alt-serializer-abi/replay.py"))


class SerializerABI(unittest.TestCase):
    def test_replay(self):
        report = M["replay"]()
        self.assertEqual(report["stats"], dict(windows=135, bytes=81955, fields=662, gain=2466,
                                               exact=0, masked=841))
        self.assertEqual(report["roles"], dict(reserve=197, key=86, slice=37, add=105, sub=105,
                                               unreachable=66, unreachable_site=66))
        rows = report["records"]
        starts = {r["start"] for r in rows}
        self.assertEqual(len(starts), 135)
        for row in rows:
            a = row["start"]
            lo, hi = row["brackets"]
            self.assertTrue(lo[0] < a < hi[0])
            self.assertEqual(lo[2], hi[2])
            self.assertNotIn(lo[0], starts)
            self.assertNotIn(hi[0], starts)
            for field in row["fields"]:
                x, y = field["witnesses"]
                self.assertNotEqual(x[0], y[0])
                self.assertTrue(starts.isdisjoint([x[0], y[0]]))
                if field["role"] in ("add", "sub"):
                    self.assertTrue(x[0] < a < y[0])

    def test_bracketing_requires_both_sides_and_agreement(self):
        lo, hi = (1, 0, 7), (4, 0, 7)
        self.assertEqual(M["bracket"]([lo, hi], 2), (lo, hi))
        for hits in ([lo], [hi], [lo, (2, 0, 7)], [lo, (3, 0, 8), hi]):
            self.assertIsNone(M["bracket"](hits, 2))

    def test_compiler_argument_change(self):
        code = bytes.fromhex("b90100000041b801000000e800000000")
        field = dict(offset=12, kind=4)
        self.assertEqual(M["classify"](code, field), "reserve")
        for i in [1, 7, 11]:
            changed = bytearray(code)
            changed[i] ^= 2
            self.assertIsNone(M["classify"](changed, field))

    def test_swapped_locations(self):
        elf = M["V"]
        t = elf["Target"]((ROOT / elf["TARGET_REL"]).read_bytes())
        M["validate"](t, {}, "add", 0x646a190)
        M["validate"](t, {}, "sub", 0x646a160)
        with self.assertRaisesRegex(ValueError, "location"):
            M["validate"](t, {}, "sub", 0x646a190)
