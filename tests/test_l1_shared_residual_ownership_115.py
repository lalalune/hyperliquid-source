import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3914-l1-shared-residual-ownership'
SPEC = importlib.util.spec_from_file_location('l1_shared_residual_ownership_115', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
sys.modules['l1_shared_residual_ownership_115'] = verify
SPEC.loader.exec_module(verify)


class L1SharedResidualOwnership115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Target()
        cls.rows = verify.load()
        cls.records = verify.json.loads((PACKET / 'records.json').read_text())

    def test_every_anchor_holds(self):
        self.assertEqual(verify.check(self.target, self.rows), self.records['anchors'])
        self.assertEqual(verify.summary(self.rows), self.records['verdicts'])

    def test_controls_are_rejected(self):
        self.assertEqual(verify.controls(self.target, self.rows), 11)

    def test_abi_decode_instances_share_one_panic_path(self):
        family = [r for r in self.rows if 'T:0x452a890' in r['anchors']]
        self.assertEqual(len(family), 16)
        self.assertEqual({r['owner'] for r in family}, {'l1-shared'})


if __name__ == '__main__':
    unittest.main()
