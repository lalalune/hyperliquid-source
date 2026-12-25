import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3918-evm-slot-store-3d49270'
spec = importlib.util.spec_from_file_location('evm_slot_store_3d49270', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmSlotStore3d49270Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text())
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.bodies)

    def test_no_registry_dependency(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
