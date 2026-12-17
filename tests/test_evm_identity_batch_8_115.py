import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-identity-batch-8'
spec = importlib.util.spec_from_file_location('evm_identity_batch_8', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmIdentityBatch8Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text())
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.bodies)

    def test_harness_lockfile_zero_registry(self):
        lock = (PACKET / 'harness/Cargo.lock').read_text()
        self.assertNotIn('registry+', lock)


if __name__ == '__main__':
    unittest.main()
