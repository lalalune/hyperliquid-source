import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-action-dispatch-hash32-parse-44daf80'
spec = importlib.util.spec_from_file_location('action_dispatch_hash32_parse_44daf80', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ActionDispatchHash32Parse44daf80Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.bodies)

    def test_harness_pins(self):
        lock = (PACKET / 'harness/Cargo.lock').read_text(encoding='utf-8')
        for name, version in (('bs58', '0.5.1'), ('const-hex', '1.14.0'), ('tikv-jemallocator', '0.6.0')):
            self.assertIn(f'name = "{name}"\nversion = "{version}"', lock)


if __name__ == '__main__':
    unittest.main()
