"""RE-002 #11364: tests for the Slice 1 bulk unwind comparison supplement."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w1"

SPEC = importlib.util.spec_from_file_location("unwind_sweep_w1_11364", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepW1_11364(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_committed_supplement_verdicts(self):
        rows, _, totals = mod.check(self.target)
        self.assertGreaterEqual(rows, 6107)
        self.assertGreaterEqual(totals["open.equal"]["windows"], 5860)
        self.assertEqual(sum(v["windows"] for v in totals.values()), rows)

    def test_negative_controls_all_rejected(self):
        results = mod.controls(self.target)
        self.assertGreaterEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", f"negative control accepted: {name}")


if __name__ == "__main__":
    unittest.main()
