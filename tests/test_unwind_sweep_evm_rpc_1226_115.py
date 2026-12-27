"""RE-002 #11364 / #3922: the unwind rows of 54 evm-rpc windows follow from the records and #115."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-1226'
SPEC = importlib.util.spec_from_file_location('unwind_sweep_evm_rpc_1226', PACKET / 'verify.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepEvmRpc1226(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target, cls.known = mod.unwind.load_target(), mod.registry()
        cls.rows, cls.records = mod.read()

    def test_rows(self):
        found = mod.check(self.target, self.rows, self.records, self.known)
        self.assertEqual({k: v['windows'] for k, v in found.items()}, {'equal': 49, 'padding': 5})

    def test_controls(self):
        found = mod.controls(self.target, self.rows, self.records, self.known)
        self.assertEqual({outcome for _, outcome in found}, {'rejected'})
        self.assertEqual(len(found), 8)


if __name__ == '__main__':
    unittest.main()
