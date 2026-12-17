import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-liner-abbreviation-bytes"


class LinerAbbreviationBytes(unittest.TestCase):
    def test_recorded_comparison_and_controls(self):
        spec = importlib.util.spec_from_file_location("liner_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmp = mod.check()
        self.assertEqual(cmp["bytes"], 375)
        self.assertEqual(cmp["equal_non_relocation_bytes"], 337)
        self.assertEqual(cmp["non_relocation_difference_offsets"], [185, 187])
        self.assertFalse(cmp["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
