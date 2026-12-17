import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes"


class NestedQcDecisionBytes(unittest.TestCase):
    def test_recorded_partial_comparison_and_controls(self):
        spec = importlib.util.spec_from_file_location("nested_qc_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmp = mod.check()
        self.assertEqual(cmp["bytes"], 749)
        self.assertEqual(cmp["equal_non_relocation_bytes"], 315)
        self.assertEqual(cmp["non_relocation_bytes"], 689)
        diffs = cmp["non_relocation_difference_offsets"]
        self.assertEqual(min(diffs), 52)
        self.assertEqual([d for d in diffs if d > 457], [631])
        self.assertFalse(cmp["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
