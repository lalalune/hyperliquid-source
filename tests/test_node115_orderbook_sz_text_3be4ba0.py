import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-orderbook-sz-text-3be4ba0'
spec = importlib.util.spec_from_file_location('orderbook_sz_text_3be4ba0', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class OrderbookSzText3be4ba0Test(unittest.TestCase):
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
        for name, version in (('rust_decimal', '1.36.0'), ('arrayvec', '0.7.6'), ('tikv-jemallocator', '0.6.0')):
            self.assertIn(f'name = "{name}"\nversion = "{version}"', lock)


if __name__ == '__main__':
    unittest.main()
