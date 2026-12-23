import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-block-hash-43c8b20'
spec = importlib.util.spec_from_file_location('evm_block_hash_43c8b20', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmBlockHash43c8b20Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text())
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.bodies)

    def test_harness_pins(self):
        lock = (PACKET / 'harness/Cargo.lock').read_text()
        for name, version in (('alloy-primitives', '1.7.3'), ('keccak-asm', '0.1.6'), ('tikv-jemallocator', '0.6.0')):
            self.assertIn(f'name = "{name}"\nversion = "{version}"', lock)


if __name__ == '__main__':
    unittest.main()
