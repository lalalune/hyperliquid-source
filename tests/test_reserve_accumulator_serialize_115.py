import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-node115-reserve-accumulator-serialize'
spec = importlib.util.spec_from_file_location('reserve_accumulator_serialize', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ReserveAccumulatorSerializeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = packet.json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)

    def test_controls(self):
        packet.controls(self.image, self.bodies)


if __name__ == '__main__':
    unittest.main()
