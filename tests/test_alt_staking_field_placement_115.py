"""Static #115 staking switch, constant pool and key placement replay."""
import copy
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-alt-staking-field-placement"
M = runpy.run_path(str(PACKET / "replay.py"))


class StakingPlacement(unittest.TestCase):
    def test_rebuild_all_fields(self):
        self.assertEqual(M["replay"](False), {
            "windows": 36, "bytes": 30009, "gain": 751,
            "placed": {"switch": 39, "simd": 140, "key": 5, "got": 5},
        })

    def test_corrupt_last_switch_arm(self):
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        obj, _ = v["build"](ROOT / v["SOURCE_REL"])
        fields = M["operands"](obj, obj.function("c_staking", "visit_bytes_rmp"))
        self.assertEqual([len(x) for _, kind, x in fields if kind == "switch"], [31, 16])
        bad = copy.deepcopy(fields)
        next(arms for _, kind, arms in bad if kind == "switch")[-1] += 1
        with self.assertRaisesRegex(ValueError, "ambiguous switch"):
            M["resolve"](target, {0x2BA6950: bad})
