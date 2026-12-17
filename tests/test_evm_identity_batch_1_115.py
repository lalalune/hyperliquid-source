import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-identity-batch-1'
spec = importlib.util.spec_from_file_location('evm_identity_batch_1', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmIdentityBatch1Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text())
        cls.body = (PACKET / 'body.bin').read_bytes()
        cls.relocations = cls.recorded['records'][0]['relocations']

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.body, self.relocations), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.body, self.relocations)


if __name__ == '__main__':
    unittest.main()
