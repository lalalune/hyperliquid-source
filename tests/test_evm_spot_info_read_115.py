import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-spot-info-read'
spec = importlib.util.spec_from_file_location('evm_spot_info_read', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class EvmSpotInfoReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())

    def test_target_facts(self):
        packet.check(self.image)

    def test_controls(self):
        packet.controls(self.image)


if __name__ == '__main__':
    unittest.main()
