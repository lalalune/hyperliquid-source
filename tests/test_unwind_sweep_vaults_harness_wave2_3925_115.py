"""RE-002 #11364 / #3925: nine vaults harness-wave2 unwind rows recheck against #115 and the controls reject."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-vaults-harness-wave2'
SPEC = importlib.util.spec_from_file_location('unwind_sweep_vaults_harness_wave2_3925', PACKET / 'verify.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepVaultsHarnessWave23925(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_rows_recheck(self):
        rows, totals = mod.check(self.target)
        self.assertEqual(rows, 9)
        self.assertEqual(totals, {'equal': {'windows': 8, 'fde_bytes': 660, 'lsda_bytes': 326}, 'padding': {'windows': 1, 'fde_bytes': 84, 'lsda_bytes': 69}})

    def test_negative_controls_rejected(self):
        results = mod.controls(self.target)
        self.assertEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, 'rejected', name)


if __name__ == '__main__':
    unittest.main()
