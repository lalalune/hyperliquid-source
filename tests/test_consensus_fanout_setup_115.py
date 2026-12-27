"""Check the five broadcast setup paths and the boundaries of the comparison."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-fanout-setup"
spec = importlib.util.spec_from_file_location("setup_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def flip(data, pos, mask=1):
    out = bytearray(data)
    out[pos] ^= mask
    return bytes(out)


class BroadcastSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.node = cls.target.body(v.prefix.START, 1050)
        cls.raw = (v.UNWIND / "constructor.bin").read_bytes()
        cls.frame = json.loads((v.UNWIND / "frame.json").read_bytes())
        cls.placed = v.place(cls.raw)

    def test_replay(self):
        result = v.check(self.target, self.raw, self.frame)
        self.assertEqual(result, json.loads((HERE / "records.json").read_bytes()))
        self.assertEqual(len(result["comparisons"]), 26)
        self.assertEqual(sum(len(case[3]) for case in result["comparisons"]), 68)

    def test_code_unequal(self):
        self.assertEqual(sum(a != b for a, b in zip(self.raw, self.node, strict=True)), 222)
        self.assertEqual(sum(a != b for a, b in zip(self.placed, self.node, strict=True)), 188)
        self.assertEqual(self.placed[296:], self.node[296:])

    def test_live_state(self):
        paths, kills = v.prefix.compare(self.placed, self.node)
        self.assertEqual(paths, ["00", "01", "100", "101", "11"])
        self.assertEqual(kills, [(484, 15), (501, 12), (966, 12), (972, 15)])

    def test_tree_and_ring(self):
        for offset in (0x55, 0x5d, 0x86):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "state differs"):
                v.prefix.compare(flip(self.placed, offset), self.node)

    def test_scratch_register_read(self):
        for offset in (0x1e6, 0x1f8):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "live"):
                v.prefix.suffix(flip(self.node, offset, 8))

    def test_bad_spill(self):
        with self.assertRaisesRegex(ValueError, "overlap"):
            v.prefix.compare(flip(self.placed, 0x125), self.node)

    def test_clock(self):
        with self.assertRaisesRegex(ValueError, "clock"):
            v.prefix.compare(flip(self.placed, 0x22), self.node)

    def test_loop_change(self):
        with self.assertRaisesRegex(ValueError, "common suffix"):
            v.prefix.compare(flip(self.placed, 0x1d2), self.node)

    def test_relocation(self):
        for offset in v.prior.CALLS:
            with self.assertRaisesRegex(ValueError, "relocation field"):
                v.place(flip(self.raw, offset))
