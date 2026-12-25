"""RE-002 #11364 / #3911: transport unwind sweep (build.sh packets) rows recheck against #115 and the controls reject."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-transport-scripts"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_transport_scripts_3911", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepTransportScripts3911(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_rows_recheck(self):
        rows, dropped, totals = mod.check(self.target)
        self.assertEqual(rows, 39)
        self.assertEqual(totals["open.equal"]["windows"], 37)
        self.assertEqual(sum(v["windows"] for v in totals.values()), rows)

    def test_negative_controls_rejected(self):
        results = mod.controls(self.target)
        self.assertGreaterEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", name)


if __name__ == "__main__":
    unittest.main()
