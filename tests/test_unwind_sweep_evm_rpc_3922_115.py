"""RE-002 #11364 / #3922: unwind rows of seven evm-rpc windows recheck against #115 and the controls reject."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-3922'
SPEC = importlib.util.spec_from_file_location('unwind_sweep_evm_rpc_3922', PACKET / 'verify.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepEvmRpc3922(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_rows_recheck(self):
        rows, totals = mod.check(self.target)
        self.assertEqual(rows, 7)
        self.assertEqual(totals, {'equal': {'windows': 5, 'fde_bytes': 328, 'lsda_bytes': 137},
                                  'padding': {'windows': 2, 'fde_bytes': 152, 'lsda_bytes': 98}})

    def test_negative_controls_rejected(self):
        results = mod.controls(self.target)
        self.assertEqual(len(results), 8)
        for name, outcome in results:
            self.assertEqual(outcome, 'rejected', name)


if __name__ == '__main__':
    unittest.main()
