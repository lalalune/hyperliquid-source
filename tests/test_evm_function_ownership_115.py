"""Offline checks for RE-011-node115-evm-function-ownership (#3918)."""

import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-function-ownership"
NODE = ROOT / "artifacts/node/115/hl-node"


def load():
    spec = importlib.util.spec_from_file_location("re011_evm_function_ownership", PACKET / "audit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class EvmFunctionOwnership115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = load()
        cls.img = cls.a.Image()
        cls.rows = cls.a.rows()

    def row(self, start):
        return copy.deepcopy(next(r for r in self.rows if r["start"] == start))

    def test_every_anchor_holds(self):
        self.assertEqual(self.a.audit(self.img, self.rows), [])

    def test_counts(self):
        s = self.a.summary(self.rows)
        got = dict((k, (v["functions"], v["bytes"])) for k, v in s.items())
        self.assertEqual(got, {
            "dependency/inferred": (14, 28445), "dependency/intrinsic": (9, 32163),
            "evm/inferred": (61, 106716), "evm/intrinsic": (159, 540616), "open/unknown": (5, 3426),
            "other/inferred": (14, 15865), "other/intrinsic": (21, 31720)})

    def test_census_is_listed_or_compared(self):
        windows, _ = self.a.registered(self.rows)
        self.assertEqual(self.a.uncounted(self.a.census(self.img), self.rows, windows), [])

    def test_control_dropped_row_is_reported(self):
        windows, _ = self.a.registered(self.rows)
        windows = [w for w in windows if w["start"] != 0x1E95B10]
        left = [r for r in self.rows if r["start"] != 0x1E95B10]
        self.assertEqual(self.a.uncounted(self.a.census(self.img), left, windows), ["0x1e95b10"])

    def test_controls_wrong_anchor_extent_and_status(self):
        r = self.row(0x1835520)
        r["anchors"] = ["ty:struct HyperEvm with 15 elements"]
        self.assertEqual(len(self.a.audit(self.img, [r])), 1)
        r = self.row(0x38E41F0)
        r["anchors"] = ["slot:0x646e4f8"]
        self.assertEqual(len(self.a.audit(self.img, [r])), 1)
        r = self.row(0x38BEE80)
        r["end"] -= 1
        self.assertEqual(self.a.audit(self.img, [r]), [("0x38bee80", "extent is not one FDE")])
        r = self.row(0x469FA60)
        r["status"] = "evm"
        self.assertEqual(self.a.audit(self.img, [r]), [("0x469fa60", "status")])

    def test_control_a_shared_callee_is_not_sole(self):
        self.assertTrue(self.img.check(0x38D3880, "sole:0x38bf120"))
        self.assertFalse(self.img.check(0x3897200, "sole:0x38bf120"))


if __name__ == "__main__":
    unittest.main()
